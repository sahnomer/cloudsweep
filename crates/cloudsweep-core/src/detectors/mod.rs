//! Waste detectors.
//!
//! A [`Detector`] is a pure function from an [`Inventory`] (plus prices and thresholds) to
//! findings. Adding a new waste pattern means implementing the trait and registering it;
//! nothing else in the pipeline changes.
//!
//! ```
//! use cloudsweep_core::detectors::{DetectContext, Detector, DetectorRegistry};
//! use cloudsweep_core::finding::Finding;
//!
//! #[derive(Debug)]
//! struct UntaggedVolumes;
//!
//! impl Detector for UntaggedVolumes {
//!     fn id(&self) -> &'static str { "untagged-volume" }
//!     fn summary(&self) -> &'static str { "Volumes without an owner tag" }
//!     fn detect(&self, _ctx: &DetectContext<'_>) -> Vec<Finding> { Vec::new() }
//! }
//!
//! let mut registry = DetectorRegistry::builtin();
//! registry.register(UntaggedVolumes);
//! assert!(registry.get("untagged-volume").is_some());
//! ```

mod ebs;
mod eip;
mod eks;
mod elb;
mod kms;
mod logs;
mod nat;
pub mod rightsizing;
mod s3;
mod snapshots;
pub mod stats;

use std::fmt;

use chrono::{DateTime, Utc};

use crate::config::Thresholds;
use crate::finding::Finding;
use crate::model::{Inventory, MetricKind, MetricSeries};
use crate::pricing::PricingProvider;
use crate::usage::UsageFamily;

pub use ebs::{Gp2ToGp3, UnattachedVolume, volume_monthly_cost};
pub use eip::UnassociatedElasticIp;
pub use eks::{EksExtendedSupport, IdleEksCluster};
pub use elb::IdleLoadBalancer;
pub use kms::S3SseKmsWithoutBucketKey;
pub use logs::{LogGroupInfiniteRetention, LogIngestionSpike};
pub use nat::NatGatewayMissingEndpoint;
pub use rightsizing::{Ec2Rightsizing, OldGenerationInstance, RdsRightsizing};
pub use s3::S3NoLifecycle;
pub use snapshots::OrphanedSnapshot;

/// Bytes per GB as AWS bills it (GiB).
pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Everything a detector may look at.
#[derive(Debug, Clone, Copy)]
pub struct DetectContext<'a> {
    pub inventory: &'a Inventory,
    pub pricing: &'a dyn PricingProvider,
    pub thresholds: &'a Thresholds,
    pub now: DateTime<Utc>,
}

impl DetectContext<'_> {
    /// Whole days between `t` and now.
    pub fn age_days(&self, t: Option<DateTime<Utc>>) -> Option<i64> {
        t.map(|t| (self.now - t).num_days())
    }

    pub fn metric(
        &self,
        account_id: &str,
        region: &str,
        kind: MetricKind,
        resource_id: &str,
    ) -> Option<&MetricSeries> {
        self.inventory
            .metrics
            .get(account_id, region, kind, resource_id)
    }
}

/// A waste pattern.
pub trait Detector: Send + Sync + fmt::Debug {
    /// Stable kebab-case id, used in finding ids, config and ignore tags.
    fn id(&self) -> &'static str;
    /// One-line description for `cloudsweep detectors`.
    fn summary(&self) -> &'static str;
    /// Inspect the inventory and report findings.
    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding>;
    /// Usage families this detector can explain. The spike explainer uses it to tell
    /// "a detector looked and found no waste" from "no detector covers this usage type".
    fn covers(&self) -> &'static [UsageFamily] {
        &[]
    }
}

/// An ordered set of detectors.
#[derive(Default)]
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn Detector>>,
}

impl fmt::Debug for DetectorRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.detectors.iter().map(|d| d.id()))
            .finish()
    }
}

impl DetectorRegistry {
    /// All built-in detectors.
    pub fn builtin() -> Self {
        let mut r = Self::default();
        r.register(UnattachedVolume)
            .register(Gp2ToGp3)
            .register(OrphanedSnapshot)
            .register(UnassociatedElasticIp)
            .register(IdleLoadBalancer)
            .register(Ec2Rightsizing)
            .register(RdsRightsizing)
            .register(OldGenerationInstance)
            .register(NatGatewayMissingEndpoint)
            .register(IdleEksCluster)
            .register(EksExtendedSupport)
            .register(LogIngestionSpike)
            .register(LogGroupInfiniteRetention)
            .register(S3NoLifecycle)
            .register(S3SseKmsWithoutBucketKey);
        r
    }

    pub fn register(&mut self, detector: impl Detector + 'static) -> &mut Self {
        self.detectors.push(Box::new(detector));
        self
    }

    pub fn get(&self, id: &str) -> Option<&dyn Detector> {
        self.detectors
            .iter()
            .find(|d| d.id() == id)
            .map(AsRef::as_ref)
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Detector> {
        self.detectors.iter().map(AsRef::as_ref)
    }

    /// Which detectors (by id) cover each usage family, skipping `disabled` ids.
    pub fn coverage(&self, disabled: &[String]) -> crate::spike::Coverage {
        let mut c = crate::spike::Coverage::default();
        for d in self
            .iter()
            .filter(|d| !disabled.iter().any(|x| x == d.id()))
        {
            for f in d.covers() {
                c.add(*f, d.id());
            }
        }
        c
    }

    pub fn len(&self) -> usize {
        self.detectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Small builders for detector unit tests.
    use chrono::{DateTime, Duration, TimeZone, Utc};

    use crate::model::*;

    pub const ACCT: &str = "123456789012";
    pub const REGION: &str = "eu-west-1";

    pub fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap()
    }

    pub fn days_ago(d: i64) -> Option<DateTime<Utc>> {
        Some(now() - Duration::days(d))
    }

    pub fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    pub fn volume(id: &str, vt: VolumeType, size: u32, state: &str, age_days: i64) -> Volume {
        Volume {
            account_id: ACCT.into(),
            region: REGION.into(),
            volume_id: id.into(),
            availability_zone: "eu-west-1a".into(),
            volume_type: vt,
            size_gib: size,
            iops: None,
            throughput: None,
            state: state.into(),
            create_time: days_ago(age_days),
            attached_instance_ids: if state == "in-use" {
                vec!["i-1".into()]
            } else {
                vec![]
            },
            snapshot_id: None,
            tags: Tags::new(),
        }
    }

    pub fn instance(id: &str, itype: &str) -> Instance {
        Instance {
            account_id: ACCT.into(),
            region: REGION.into(),
            instance_id: id.into(),
            instance_type: itype.into(),
            state: "running".into(),
            launch_time: days_ago(60),
            architecture: Some("x86_64".into()),
            platform_details: Some("Linux/UNIX".into()),
            vpc_id: Some("vpc-1".into()),
            tags: Tags::new(),
        }
    }

    /// Hourly series with constant value.
    pub fn hourly(id: &str, hours: i64, f: impl Fn(i64) -> f64) -> MetricSeries {
        MetricSeries {
            id: id.into(),
            label: None,
            points: (0..hours)
                .map(|h| (now() - Duration::hours(hours - h), f(h)))
                .collect(),
        }
    }

    pub fn daily(id: &str, values: &[f64]) -> MetricSeries {
        let n = values.len() as i64;
        MetricSeries {
            id: id.into(),
            label: None,
            points: values
                .iter()
                .enumerate()
                .map(|(i, v)| (now() - Duration::days(n - i as i64), *v))
                .collect(),
        }
    }
}
