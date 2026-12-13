//! EBS volume detectors: unattached volumes and gp2 -> gp3 migration.

use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::{Volume, VolumeType};
use crate::pricing::{PriceKey, PricingProvider};
use crate::usage::UsageFamily;

/// gp3 includes 3,000 IOPS and 125 MB/s at no extra charge.
const GP3_BASE_IOPS: u32 = 3000;
const GP3_BASE_THROUGHPUT: u32 = 125;

/// Monthly cost of a volume: storage plus provisioned performance.
pub fn volume_monthly_cost(pricing: &dyn PricingProvider, v: &Volume) -> f64 {
    let r = v.region.as_str();
    let storage = pricing
        .price(r, &PriceKey::EbsStorage(v.volume_type))
        .unwrap_or(0.0)
        * f64::from(v.size_gib);
    let perf = match v.volume_type {
        VolumeType::Gp3 => {
            let iops = v
                .iops
                .unwrap_or(GP3_BASE_IOPS)
                .saturating_sub(GP3_BASE_IOPS);
            let tput = v
                .throughput
                .unwrap_or(GP3_BASE_THROUGHPUT)
                .saturating_sub(GP3_BASE_THROUGHPUT);
            f64::from(iops) * pricing.price(r, &PriceKey::Gp3Iops).unwrap_or(0.0)
                + f64::from(tput) * pricing.price(r, &PriceKey::Gp3Throughput).unwrap_or(0.0)
        }
        VolumeType::Io1 | VolumeType::Io2 => {
            f64::from(v.iops.unwrap_or(0))
                * pricing.price(r, &PriceKey::ProvisionedIops).unwrap_or(0.0)
        }
        _ => 0.0,
    };
    storage + perf
}

fn volume_ref(v: &Volume) -> ResourceRef {
    ResourceRef {
        kind: ResourceKind::EbsVolume,
        id: v.volume_id.clone(),
        account_id: v.account_id.clone(),
        region: v.region.clone(),
        name: v.tags.get("Name").cloned(),
        created: v.create_time,
    }
}

/// EBS volumes in the `available` state: paid for, attached to nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnattachedVolume;

impl Detector for UnattachedVolume {
    fn id(&self) -> &'static str {
        "unattached-ebs-volume"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::EbsVolume]
    }

    fn summary(&self) -> &'static str {
        "EBS volumes not attached to any instance (state=available)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .volumes
            .iter()
            .filter(|v| v.state == "available")
            .map(|v| {
                let cost = volume_monthly_cost(ctx.pricing, v);
                let age = ctx.age_days(v.create_time);
                let confidence = match age {
                    Some(d) if d >= ctx.thresholds.unattached_volume_grace_days => Confidence::High,
                    _ => Confidence::Medium,
                };
                let snap_cost = f64::from(v.size_gib)
                    * ctx
                        .pricing
                        .price(&v.region, &PriceKey::SnapshotStorage)
                        .unwrap_or(0.0);
                let mut b = FindingBuilder::new(
                    self.id(),
                    volume_ref(v),
                    format!(
                        "Unattached {} volume {} ({} GiB) costs {}/mo",
                        v.volume_type,
                        v.volume_id,
                        v.size_gib,
                        fmt_usd(cost)
                    ),
                )
                .explanation(
                    "The volume is not attached to any instance, so nothing can read or write \
                     it, yet storage and provisioned performance are billed every hour.",
                )
                .evidence("State=available, Attachments=[]")
                .evidence(format!(
                    "{} {} GiB{}",
                    v.volume_type,
                    v.size_gib,
                    v.iops.map(|i| format!(", {i} IOPS")).unwrap_or_default()
                ))
                .cost(cost, cost)
                .confidence(confidence)
                .risk(Risk::Medium)
                .remediation(
                    "Snapshot the volume, then delete it",
                    vec![Action::DeleteVolume {
                        volume_id: v.volume_id.clone(),
                        snapshot_first: true,
                    }],
                )
                .note(format!(
                    "The safety snapshot costs up to {}/mo (billed on used blocks); expire it \
                     after your retention period.",
                    fmt_usd(snap_cost)
                ))
                .note("CloudTrail DetachVolume events show when and by whom it was detached.")
                .driver(CostDriver::with_detail(
                    UsageFamily::EbsVolume,
                    v.volume_type.as_str(),
                ))
                .tags(&v.tags);
                if let Some(d) = age {
                    b = b.evidence(format!("Created {d} days ago"));
                }
                if let Some(s) = &v.snapshot_id {
                    b = b.evidence(format!("Restored from {s}"));
                }
                b.build()
            })
            .collect()
    }
}

/// gp2 volumes that would be cheaper (and at least as fast) as gp3.
#[derive(Debug, Default, Clone, Copy)]
pub struct Gp2ToGp3;

impl Gp2ToGp3 {
    /// gp3 settings matching a gp2 volume's baseline: 3 IOPS/GiB (100..16,000) and
    /// up to 250 MiB/s for volumes over 170 GiB.
    pub fn equivalent(size_gib: u32) -> (u32, u32) {
        let iops = (3 * size_gib).clamp(100, 16_000).max(GP3_BASE_IOPS);
        let throughput = if size_gib > 170 {
            250
        } else {
            GP3_BASE_THROUGHPUT
        };
        (iops, throughput)
    }
}

impl Detector for Gp2ToGp3 {
    fn id(&self) -> &'static str {
        "gp2-to-gp3"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::EbsVolume]
    }

    fn summary(&self) -> &'static str {
        "In-use gp2 volumes that are ~20% cheaper as gp3 with equal baseline performance"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .volumes
            .iter()
            .filter(|v| v.volume_type == VolumeType::Gp2 && v.state == "in-use")
            .filter_map(|v| {
                let current = volume_monthly_cost(ctx.pricing, v);
                let (iops, throughput) = Self::equivalent(v.size_gib);
                let target = Volume {
                    volume_type: VolumeType::Gp3,
                    iops: Some(iops),
                    throughput: Some(throughput),
                    ..v.clone()
                };
                let new_cost = volume_monthly_cost(ctx.pricing, &target);
                let savings = current - new_cost;
                (savings > 0.0).then(|| {
                    FindingBuilder::new(
                        self.id(),
                        volume_ref(v),
                        format!(
                            "gp2 volume {} ({} GiB) is {} cheaper as gp3",
                            v.volume_id,
                            v.size_gib,
                            fmt_usd(savings)
                        ),
                    )
                    .explanation(
                        "gp3 costs ~20% less per GiB than gp2 and decouples IOPS/throughput from \
                         size. The migration is online (Elastic Volumes), with no detach or reboot.",
                    )
                    .evidence(format!(
                        "gp2 {} GiB -> baseline {} IOPS",
                        v.size_gib,
                        (3 * v.size_gib).clamp(100, 16_000)
                    ))
                    .evidence(format!(
                        "gp3 equivalent: {iops} IOPS, {throughput} MiB/s: {} vs {}",
                        fmt_usd(new_cost),
                        fmt_usd(current)
                    ))
                    .cost(current, savings)
                    .confidence(Confidence::High)
                    .risk(Risk::Low)
                    .remediation(
                        "Modify the volume type to gp3 in place",
                        vec![Action::ModifyVolume {
                            volume_id: v.volume_id.clone(),
                            volume_type: "gp3".into(),
                            iops: (iops > GP3_BASE_IOPS).then_some(iops),
                            throughput: (throughput > GP3_BASE_THROUGHPUT).then_some(throughput),
                        }],
                    )
                    .note("A volume can be modified once every 6 hours; optimisation runs in the background.")
                    .driver(CostDriver::with_detail(UsageFamily::EbsVolume, "gp2"))
                    .tags(&v.tags)
                    .build()
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::Inventory;
    use crate::pricing::PriceTable;

    fn run(d: &dyn Detector, inv: &Inventory) -> Vec<Finding> {
        let pricing = PriceTable::embedded();
        let thresholds = Thresholds::default();
        d.detect(&DetectContext {
            inventory: inv,
            pricing: &pricing,
            thresholds: &thresholds,
            now: now(),
        })
    }

    #[test]
    fn flags_only_available_volumes() {
        let mut inv = Inventory::empty(now());
        inv.volumes = vec![
            volume("vol-a", VolumeType::Gp2, 500, "available", 30),
            volume("vol-b", VolumeType::Gp2, 500, "in-use", 30),
        ];
        let f = run(&UnattachedVolume, &inv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].resource.id, "vol-a");
        assert_eq!(f[0].monthly_savings, 55.0); // 500 GiB * $0.11
        assert_eq!(f[0].confidence, Confidence::High);
        assert!(matches!(
            f[0].remediation.actions[0],
            Action::DeleteVolume {
                snapshot_first: true,
                ..
            }
        ));
    }

    #[test]
    fn fresh_unattached_volume_is_medium_confidence() {
        let mut inv = Inventory::empty(now());
        inv.volumes = vec![volume("vol-a", VolumeType::Gp3, 100, "available", 1)];
        assert_eq!(
            run(&UnattachedVolume, &inv)[0].confidence,
            Confidence::Medium
        );
    }

    #[test]
    fn gp3_equivalent_matches_gp2_baseline() {
        assert_eq!(Gp2ToGp3::equivalent(100), (3000, 125));
        assert_eq!(Gp2ToGp3::equivalent(2000), (6000, 250));
        assert_eq!(Gp2ToGp3::equivalent(10_000), (16_000, 250));
    }

    #[test]
    fn gp2_to_gp3_savings_account_for_extra_iops() {
        let mut inv = Inventory::empty(now());
        inv.volumes = vec![volume("vol-big", VolumeType::Gp2, 2000, "in-use", 300)];
        let f = run(&Gp2ToGp3, &inv);
        assert_eq!(f.len(), 1);
        // gp2: 2000*0.11 = 220. gp3: 2000*0.088 + 3000*0.0055 + 125*0.044 = 176 + 16.5 + 5.5 = 198.
        assert_eq!(f[0].monthly_cost, 220.0);
        assert_eq!(f[0].monthly_savings, 22.0);
        assert!(matches!(
            &f[0].remediation.actions[0],
            Action::ModifyVolume {
                iops: Some(6000),
                throughput: Some(250),
                ..
            }
        ));
    }
}
