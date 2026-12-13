//! Orphaned EBS snapshots: the source volume is gone and no registered AMI uses them.

use std::collections::{BTreeMap, HashSet};

use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::Snapshot;
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

/// Placeholder volume id AWS reports for snapshots created by `CopySnapshot`.
const COPIED_SNAPSHOT_VOLUME: &str = "vol-ffffffff";

#[derive(Debug, Default, Clone, Copy)]
pub struct OrphanedSnapshot;

#[derive(Debug)]
struct Orphan<'a> {
    snap: &'a Snapshot,
    volume_gone: bool,
    ami_gone: Option<&'a str>,
}

impl Detector for OrphanedSnapshot {
    fn id(&self) -> &'static str {
        "orphaned-ebs-snapshot"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::EbsSnapshot]
    }

    fn summary(&self) -> &'static str {
        "Snapshots whose source volume or AMI no longer exists"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let inv = ctx.inventory;
        let volumes: HashSet<(&str, &str)> = inv
            .volumes
            .iter()
            .map(|v| (v.region.as_str(), v.volume_id.as_str()))
            .collect();
        let amis: HashSet<(&str, &str)> = inv
            .images
            .iter()
            .map(|i| (i.region.as_str(), i.image_id.as_str()))
            .collect();
        let ami_snapshots: HashSet<&str> = inv
            .images
            .iter()
            .flat_map(|i| i.snapshot_ids.iter().map(String::as_str))
            .collect();

        let orphans: Vec<Orphan<'_>> = inv
            .snapshots
            .iter()
            .filter(|s| s.state == "completed")
            .filter(|s| !ami_snapshots.contains(s.snapshot_id.as_str()))
            // Retention for these is owned by AWS Backup / Data Lifecycle Manager.
            .filter(|s| {
                !s.tags
                    .keys()
                    .any(|k| k.starts_with("aws:backup:") || k.starts_with("aws:dlm:"))
            })
            .filter(|s| {
                ctx.age_days(s.start_time)
                    .is_some_and(|d| d >= ctx.thresholds.orphan_snapshot_min_age_days)
            })
            .filter_map(|s| {
                let volume_gone = match s.volume_id.as_deref() {
                    None | Some(COPIED_SNAPSHOT_VOLUME) => false,
                    Some(v) => !volumes.contains(&(s.region.as_str(), v)),
                };
                let ami_gone = s
                    .created_for_ami()
                    .filter(|ami| !amis.contains(&(s.region.as_str(), ami)));
                (volume_gone || ami_gone.is_some()).then_some(Orphan {
                    snap: s,
                    volume_gone,
                    ami_gone,
                })
            })
            .collect();

        // Snapshots are incremental: in a chain from the same volume, only the oldest holds
        // a full copy. Estimate the rest at `snapshot_incremental_ratio` of the volume size.
        let mut chains: BTreeMap<(&str, &str), Vec<&Orphan<'_>>> = BTreeMap::new();
        for o in &orphans {
            let vol = o.snap.volume_id.as_deref().unwrap_or(&o.snap.snapshot_id);
            chains.entry((&o.snap.region, vol)).or_default().push(o);
        }

        let mut findings = Vec::new();
        for chain in chains.values_mut() {
            chain.sort_by_key(|o| o.snap.start_time);
            let chain_len = chain.len();
            for (pos, o) in chain.iter().enumerate() {
                findings.push(self.finding(ctx, o, pos, chain_len));
            }
        }
        findings
    }
}

impl OrphanedSnapshot {
    fn finding(
        &self,
        ctx: &DetectContext<'_>,
        o: &Orphan<'_>,
        pos: usize,
        chain_len: usize,
    ) -> Finding {
        let s = o.snap;
        let price = ctx
            .pricing
            .price(&s.region, &PriceKey::SnapshotStorage)
            .unwrap_or(0.0);
        let archive = ctx
            .pricing
            .price(&s.region, &PriceKey::SnapshotArchive)
            .unwrap_or(0.0);
        let ratio = if pos == 0 {
            1.0
        } else {
            ctx.thresholds.snapshot_incremental_ratio
        };
        let billed_gib = f64::from(s.volume_size_gib) * ratio;
        let cost = billed_gib * price;
        let age = ctx.age_days(s.start_time).unwrap_or_default();

        let reason = match (o.volume_gone, o.ami_gone) {
            (_, Some(ami)) => format!("AMI {ami} was deregistered"),
            _ => format!(
                "source volume {} was deleted",
                s.volume_id.as_deref().unwrap_or("?")
            ),
        };
        let confidence = if age >= 30 {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut b = FindingBuilder::new(
            self.id(),
            ResourceRef {
                kind: ResourceKind::EbsSnapshot,
                id: s.snapshot_id.clone(),
                account_id: s.account_id.clone(),
                region: s.region.clone(),
                name: s.tags.get("Name").cloned(),
                created: s.start_time,
            },
            format!(
                "Orphaned snapshot {} ({} GiB, {age} days old): {reason}",
                s.snapshot_id, s.volume_size_gib
            ),
        )
        .explanation(
            "Nothing can restore from this snapshot through a live volume or AMI any more; it is \
             only kept by inertia and billed every month.",
        )
        .evidence(reason.clone())
        .evidence("Not referenced by any registered AMI block device mapping")
        .evidence(format!(
            "Estimated billed size {billed_gib:.0} GiB ({})",
            if pos == 0 {
                "oldest in chain: full copy".to_owned()
            } else {
                format!(
                    "incremental, assumed {:.0}% of volume; {chain_len} orphans share this source",
                    ratio * 100.0
                )
            }
        ))
        .cost(cost, cost)
        .confidence(confidence)
        .risk(Risk::Medium)
        .remediation(
            "Delete the snapshot (or move it to the archive tier if it must be kept)",
            vec![Action::DeleteSnapshot {
                snapshot_id: s.snapshot_id.clone(),
            }],
        )
        .note(format!(
            "Archive tier alternative: ~{}/mo, 90-day minimum, restores take 24-72h.",
            fmt_usd(billed_gib * archive)
        ))
        .note("Deleting a snapshot only frees blocks not referenced by other snapshots of the same volume.")
        .driver(CostDriver::new(UsageFamily::EbsSnapshot))
        .tags(&s.tags);
        if !s.description.is_empty() {
            b = b.evidence(format!("Description: {:?}", s.description));
        }
        b.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::{Image, Inventory, Tags, VolumeType};
    use crate::pricing::PriceTable;

    fn snap(id: &str, vol: &str, size: u32, age: i64, desc: &str) -> Snapshot {
        Snapshot {
            account_id: ACCT.into(),
            region: REGION.into(),
            snapshot_id: id.into(),
            volume_id: Some(vol.into()),
            volume_size_gib: size,
            start_time: days_ago(age),
            description: desc.into(),
            state: "completed".into(),
            storage_tier: Some("standard".into()),
            tags: Tags::new(),
        }
    }

    fn run(inv: &Inventory) -> Vec<Finding> {
        let p = PriceTable::embedded();
        let t = Thresholds::default();
        OrphanedSnapshot.detect(&DetectContext {
            inventory: inv,
            pricing: &p,
            thresholds: &t,
            now: now(),
        })
    }

    #[test]
    fn flags_deleted_source_and_estimates_chain() {
        let mut inv = Inventory::empty(now());
        inv.volumes = vec![volume("vol-live", VolumeType::Gp3, 100, "in-use", 100)];
        inv.snapshots = vec![
            snap("snap-live", "vol-live", 100, 60, ""),
            snap("snap-old1", "vol-gone", 1000, 90, ""),
            snap("snap-old2", "vol-gone", 1000, 60, ""),
            snap("snap-copy", "vol-ffffffff", 50, 60, "Copied for DR"),
        ];
        let f = run(&inv);
        let ids: Vec<_> = f.iter().map(|f| f.resource.id.as_str()).collect();
        assert_eq!(ids, vec!["snap-old1", "snap-old2"]);
        assert_eq!(f[0].monthly_savings, 50.0); // full 1000 GiB * $0.05
        assert_eq!(f[1].monthly_savings, 5.0); // incremental 10%
    }

    #[test]
    fn ami_backed_snapshots_are_kept_and_deregistered_amis_flagged() {
        let mut inv = Inventory::empty(now());
        inv.images = vec![Image {
            account_id: ACCT.into(),
            region: REGION.into(),
            image_id: "ami-live".into(),
            name: None,
            state: "available".into(),
            snapshot_ids: vec!["snap-ami".into()],
            tags: Tags::new(),
        }];
        inv.snapshots = vec![
            snap(
                "snap-ami",
                "vol-gone",
                8,
                60,
                "Created by CreateImage(i-1) for ami-live",
            ),
            snap(
                "snap-dead",
                "vol-ffffffff",
                8,
                60,
                "Created by CreateImage(i-1) for ami-dead from vol-x",
            ),
        ];
        let f = run(&inv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].resource.id, "snap-dead");
        assert!(f[0].title.contains("ami-dead was deregistered"));
    }
}
