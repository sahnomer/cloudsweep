//! EKS: idle/forgotten clusters and clusters paying for extended support.

use super::stats::{max, percentile};
use super::{DetectContext, Detector, volume_monthly_cost};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use chrono::{DateTime, Utc};

use crate::model::{EksCluster, Instance, MetricKind};
use crate::pricing::{PriceKey, PricingProvider};
use crate::usage::UsageFamily;

/// `"1.31"` -> `(1, 31)`.
fn parse_version(v: &str) -> Option<(u32, u32)> {
    let (major, minor) = v.split_once('.')?;
    Some((major.parse().ok()?, minor.split('.').next()?.parse().ok()?))
}

/// `"1.32.9"` -> `"1.32"`.
fn minor_version(v: &str) -> Option<String> {
    parse_version(v).map(|(a, b)| format!("{a}.{b}"))
}

/// When the cluster's Kubernetes version leaves (or left) standard support:
/// `eks:DescribeClusterVersions` first, then the price table's version calendar.
fn standard_support_end(pricing: &dyn PricingProvider, c: &EksCluster) -> Option<DateTime<Utc>> {
    c.version_lifecycle
        .as_ref()
        .and_then(|l| l.end_of_standard_support)
        .or_else(|| {
            let v = minor_version(c.version.as_deref()?)?;
            pricing
                .eks_standard_support_end(&v)
                .and_then(|d| d.and_hms_opt(0, 0, 0))
                .map(|d| d.and_utc())
        })
}

/// Whether the control plane is billed at the extended-support rate at `now`.
fn in_extended_support(pricing: &dyn PricingProvider, c: &EksCluster, now: DateTime<Utc>) -> bool {
    // upgradePolicy STANDARD: EKS auto-upgrades at the end of standard support instead of
    // billing extended support.
    if c.support_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("STANDARD"))
    {
        return false;
    }
    if let Some(status) = c
        .version_lifecycle
        .as_ref()
        .and_then(|l| l.status.as_deref())
    {
        return status.eq_ignore_ascii_case("EXTENDED_SUPPORT");
    }
    if let Some(end) = standard_support_end(pricing, c) {
        return end <= now;
    }
    match (
        c.version.as_deref().and_then(parse_version),
        pricing
            .eks_standard_support_min_version()
            .as_deref()
            .and_then(parse_version),
    ) {
        (Some(v), Some(min)) => v < min,
        _ => false,
    }
}

/// When the cluster started paying the extended-support surcharge (the later of creation and
/// the end of standard support), if known.
fn extended_support_since(pricing: &dyn PricingProvider, c: &EksCluster) -> Option<DateTime<Utc>> {
    let end = standard_support_end(pricing, c)?;
    Some(c.created_at.map_or(end, |created| created.max(end)))
}

/// The oldest Kubernetes version still in standard support at `now` (upgrade target).
fn upgrade_target(pricing: &dyn PricingProvider, now: DateTime<Utc>) -> String {
    (20..=60)
        .map(|minor| format!("1.{minor}"))
        .find(|v| {
            pricing
                .eks_standard_support_end(v)
                .is_some_and(|end| end > now.date_naive())
        })
        .or_else(|| pricing.eks_standard_support_min_version())
        .unwrap_or_else(|| "a version in standard support".to_owned())
}

/// `(standard control plane, extended-support surcharge)` per month.
fn control_plane_monthly(
    pricing: &dyn PricingProvider,
    c: &EksCluster,
    now: DateTime<Utc>,
) -> (f64, f64) {
    let std = pricing
        .monthly(&c.region, &PriceKey::EksClusterHour)
        .unwrap_or(0.0);
    if in_extended_support(pricing, c, now) {
        let ext = pricing
            .monthly(&c.region, &PriceKey::EksExtendedSupportHour)
            .unwrap_or(std);
        (std, (ext - std).max(0.0))
    } else {
        (std, 0.0)
    }
}

fn cluster_ref(c: &EksCluster) -> ResourceRef {
    ResourceRef {
        kind: ResourceKind::EksCluster,
        id: c.name.clone(),
        account_id: c.account_id.clone(),
        region: c.region.clone(),
        name: c.arn.clone(),
        created: c.created_at,
    }
}

/// Clusters with no worker capacity, or whose nodes have done nothing for the window.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdleEksCluster;

impl IdleEksCluster {
    fn nodes<'a>(ctx: &DetectContext<'a>, c: &EksCluster) -> Vec<&'a Instance> {
        ctx.inventory
            .instances
            .iter()
            .filter(|i| {
                i.state == "running"
                    && i.account_id == c.account_id
                    && i.region == c.region
                    && i.eks_cluster() == Some(c.name.as_str())
            })
            .collect()
    }
}

impl Detector for IdleEksCluster {
    fn id(&self) -> &'static str {
        "idle-eks-cluster"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[
            UsageFamily::EksControlPlane,
            UsageFamily::EksExtendedSupport,
            UsageFamily::Ec2Instance,
            UsageFamily::EbsVolume,
        ]
    }

    fn summary(&self) -> &'static str {
        "EKS clusters with empty node groups, or whose every node is idle (CPU p95)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .eks_clusters
            .iter()
            .filter(|c| c.status == "ACTIVE")
            .filter_map(|c| {
                let nodes = Self::nodes(ctx, c);
                let desired: u32 = c.nodegroups.iter().map(|n| n.desired_size).sum();
                let (cp_std, cp_ext) = control_plane_monthly(ctx.pricing, c, ctx.now);
                let control_plane = cp_std + cp_ext;
                let node_cost: f64 = nodes
                    .iter()
                    .filter_map(|n| ctx.pricing.ec2_monthly(&n.region, &n.instance_type))
                    .sum();
                let node_volumes: Vec<&crate::model::Volume> = ctx
                    .inventory
                    .volumes
                    .iter()
                    .filter(|v| {
                        v.attached_instance_ids
                            .iter()
                            .any(|id| nodes.iter().any(|n| &n.instance_id == id))
                    })
                    .collect();
                let volume_cost: f64 = node_volumes
                    .iter()
                    .map(|v| volume_monthly_cost(ctx.pricing, v))
                    .sum();
                let age = ctx.age_days(c.created_at);

                let empty = nodes.is_empty() && desired == 0 && c.fargate_profiles.is_empty();
                let node_p95: Vec<(String, f64)> = nodes
                    .iter()
                    .filter_map(|n| {
                        let v = ctx
                            .metric(&n.account_id, &n.region, MetricKind::Ec2CpuUtilization, &n.instance_id)?
                            .values();
                        (v.len() >= ctx.thresholds.min_metric_hours)
                            .then(|| percentile(&v, 95.0).map(|p| (n.instance_id.clone(), p)))
                            .flatten()
                    })
                    .collect();
                let all_idle = !nodes.is_empty()
                    && c.fargate_profiles.is_empty()
                    && node_p95.len() == nodes.len()
                    && node_p95.iter().all(|(_, p)| *p <= ctx.thresholds.cpu_idle_p95)
                    // A node that bursts (cron jobs, CI) is in use, however low its average.
                    && nodes.iter().all(|n| {
                        ctx.metric(&n.account_id, &n.region, MetricKind::Ec2CpuPeak, &n.instance_id)
                            .and_then(|s| max(&s.values()))
                            .is_none_or(|peak| peak <= ctx.thresholds.cpu_idle_peak)
                    });
                if !empty && !all_idle {
                    return None;
                }

                let cost = control_plane + node_cost + volume_cost;
                let env = c
                    .tags
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("env") || k.eq_ignore_ascii_case("environment"))
                    .map(|(_, v)| v.to_ascii_lowercase());
                let non_prod = env
                    .as_deref()
                    .is_some_and(|e| ["dev", "test", "sandbox", "poc", "demo", "tmp"].iter().any(|p| e.contains(p)));
                let confidence = if empty || non_prod {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let title = if empty {
                    format!(
                        "EKS cluster {} has no worker nodes but its control plane costs {}/mo",
                        c.name,
                        fmt_usd(control_plane)
                    )
                } else {
                    format!(
                        "Forgotten EKS cluster {}: {} idle node(s), {}/mo in total",
                        c.name,
                        nodes.len(),
                        fmt_usd(cost)
                    )
                };
                let mut b = FindingBuilder::new(self.id(), cluster_ref(c), title)
                    .explanation(if empty {
                        "The control plane is billed hourly whether or not any workload runs. With \
                         no node groups, self-managed nodes or Fargate profiles, nothing can run."
                    } else {
                        "Every worker node has been idle for the whole window: the cluster exists \
                         but nothing meaningful runs on it. Control plane and nodes are billed hourly."
                    })
                    .evidence(format!(
                        "Kubernetes {}{}, control plane {}/mo",
                        c.version.as_deref().unwrap_or("?"),
                        if cp_ext > 0.0 {
                            " (extended support pricing)"
                        } else {
                            ""
                        },
                        fmt_usd(control_plane)
                    ))
                    .evidence(format!(
                        "{} managed node group(s), desired capacity {desired}; {} running node(s); {} Fargate profile(s)",
                        c.nodegroups.len(),
                        nodes.len(),
                        c.fargate_profiles.len()
                    ))
                    .cost(cost, cost)
                    .confidence(confidence)
                    .risk(Risk::High)
                    .remediation(
                        "Back up manifests/state, delete node groups, then delete the cluster",
                        vec![Action::DeleteEksCluster {
                            cluster_name: c.name.clone(),
                            nodegroups: c.nodegroups.iter().map(|n| n.name.clone()).collect(),
                        }],
                    )
                    .note("Export what you may need first (kubectl get all -A -o yaml, Velero backup, PV snapshots).")
                    .note("Check for load balancers, EBS volumes (PVCs) and NAT gateways created for this cluster: they outlive it.")
                    .driver(CostDriver::new(UsageFamily::EksControlPlane).amount(cp_std))
                    .cost_since(c.created_at)
                    .tags(&c.tags);
                if cp_ext > 0.0 {
                    b = b.driver(CostDriver::new(UsageFamily::EksExtendedSupport).amount(cp_ext));
                }
                if let Some(d) = age {
                    b = b.evidence(format!("Created {d} days ago"));
                }
                if let Some(e) = &env {
                    b = b.evidence(format!("Tagged env={e}"));
                }
                if !node_p95.is_empty() {
                    let worst = node_p95.iter().map(|(_, p)| *p).fold(0.0, f64::max);
                    b = b.evidence(format!(
                        "Highest node CPU p95 is {worst:.1}% over {} days ({} at {}/mo)",
                        ctx.thresholds.lookback_days,
                        nodes
                            .iter()
                            .map(|n| n.instance_type.as_str())
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(", "),
                        fmt_usd(node_cost)
                    ));
                }
                if !node_volumes.is_empty() {
                    b = b.evidence(format!(
                        "{} EBS volume(s) attached to the nodes: {}/mo",
                        node_volumes.len(),
                        fmt_usd(volume_cost)
                    ));
                }
                let mut types: Vec<&str> = nodes.iter().map(|n| n.instance_type.as_str()).collect();
                types.sort_unstable();
                types.dedup();
                for t in types {
                    let amount: f64 = nodes
                        .iter()
                        .filter(|n| n.instance_type == t)
                        .filter_map(|n| ctx.pricing.ec2_monthly(&n.region, &n.instance_type))
                        .sum();
                    b = b.driver(CostDriver::with_detail(UsageFamily::Ec2Instance, t).amount(amount));
                }
                let mut vtypes: Vec<&str> = node_volumes.iter().map(|v| v.volume_type.as_str()).collect();
                vtypes.sort_unstable();
                vtypes.dedup();
                for t in vtypes {
                    let amount: f64 = node_volumes
                        .iter()
                        .filter(|v| v.volume_type.as_str() == t)
                        .map(|v| volume_monthly_cost(ctx.pricing, v))
                        .sum();
                    b = b.driver(CostDriver::with_detail(UsageFamily::EbsVolume, t).amount(amount));
                }
                Some(b.build())
            })
            .collect()
    }
}

/// Clusters on a Kubernetes version past standard support pay 6x for the control plane.
#[derive(Debug, Default, Clone, Copy)]
pub struct EksExtendedSupport;

impl Detector for EksExtendedSupport {
    fn id(&self) -> &'static str {
        "eks-extended-support"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::EksExtendedSupport]
    }

    fn summary(&self) -> &'static str {
        "EKS clusters on a Kubernetes version billed at extended-support rates"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .eks_clusters
            .iter()
            .filter(|c| c.status == "ACTIVE" && in_extended_support(ctx.pricing, c, ctx.now))
            .map(|c| {
                let (std, surcharge) = control_plane_monthly(ctx.pricing, c, ctx.now);
                let version = c.version.as_deref().unwrap_or("?");
                let since = extended_support_since(ctx.pricing, c);
                let target = upgrade_target(ctx.pricing, ctx.now);
                let mut b = FindingBuilder::new(
                    self.id(),
                    cluster_ref(c),
                    format!(
                        "EKS cluster {} on Kubernetes {version} pays extended support: {}/mo extra",
                        c.name,
                        fmt_usd(surcharge)
                    ),
                )
                .explanation(
                    "Kubernetes versions past EKS standard support are billed at the extended \
                     support rate (AmazonEKS-Hours:extendedSupport on top of perCluster). \
                     Upgrading brings the control plane back to the standard price.",
                );
                b = match (&c.version_lifecycle, standard_support_end(ctx.pricing, c)) {
                    (Some(l), Some(end)) => b.evidence(format!(
                        "eks:DescribeClusterVersions: {version} is {} since {}",
                        l.status.as_deref().unwrap_or("past standard support"),
                        end.format("%Y-%m-%d")
                    )),
                    (None, Some(end)) => b.evidence(format!(
                        "Standard support for {version} ended {} (price table version calendar)",
                        end.format("%Y-%m-%d")
                    )),
                    _ => b.evidence(format!(
                        "Version {version} < {target} (lowest in standard support per price table)"
                    )),
                };
                if let Some(t) = &c.support_type {
                    b = b.evidence(format!("upgradePolicy.supportType {t}"));
                }
                if let Some(s) = since {
                    b = b.evidence(format!(
                        "Billed at the extended-support rate since {}",
                        s.format("%Y-%m-%d")
                    ));
                }
                b.cost(std + surcharge, surcharge)
                    .confidence(Confidence::High)
                    .risk(Risk::Medium)
                    .remediation(
                        format!("Upgrade the cluster to Kubernetes {target} or later"),
                        vec![Action::Manual {
                            description: format!(
                                "Upgrade {} control plane and node groups one minor version at a time to >= {target} (check deprecated APIs with kubent/pluto first)",
                                c.name
                            ),
                        }],
                    )
                    .note("Clusters that must never drift into extended support can set upgradePolicy supportType=STANDARD (EKS then auto-upgrades at end of standard support).")
                    .driver(CostDriver::new(UsageFamily::EksExtendedSupport).amount(surcharge))
                    .cost_since(since)
                    .tags(&c.tags)
                    .build()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::{EksNodegroup, Inventory, Tags, metric_query_id};
    use crate::pricing::PriceTable;

    fn cluster(version: &str, desired: u32) -> EksCluster {
        EksCluster {
            account_id: ACCT.into(),
            region: REGION.into(),
            name: "dev-sandbox".into(),
            arn: None,
            version: Some(version.into()),
            status: "ACTIVE".into(),
            created_at: days_ago(80),
            tags: tags(&[("env", "dev")]),
            nodegroups: vec![EksNodegroup {
                name: "ng-default".into(),
                status: "ACTIVE".into(),
                instance_types: vec!["m5.xlarge".into()],
                capacity_type: Some("ON_DEMAND".into()),
                desired_size: desired,
                min_size: 0,
                max_size: 3,
                tags: Tags::new(),
            }],
            fargate_profiles: vec![],
            support_type: None,
            version_lifecycle: None,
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
    fn empty_cluster_is_flagged() {
        let mut inv = Inventory::empty(now());
        inv.eks_clusters = vec![cluster("1.34", 0)];
        let f = run(&IdleEksCluster, &inv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].monthly_savings, 73.0);
        assert_eq!(f[0].confidence, Confidence::High);
    }

    #[test]
    fn idle_nodes_make_cluster_idle_busy_nodes_do_not() {
        for (cpu, expect) in [(1.5, 1usize), (40.0, 0)] {
            let mut inv = Inventory::empty(now());
            inv.eks_clusters = vec![cluster("1.34", 2)];
            for id in ["i-n1", "i-n2"] {
                let mut n = instance(id, "m5.xlarge");
                n.tags = tags(&[
                    ("eks:cluster-name", "dev-sandbox"),
                    ("eks:nodegroup-name", "ng-default"),
                ]);
                inv.instances.push(n);
                inv.metrics.insert(
                    ACCT,
                    REGION,
                    hourly(
                        &metric_query_id(MetricKind::Ec2CpuUtilization, id),
                        336,
                        |_| cpu,
                    ),
                );
            }
            let f = run(&IdleEksCluster, &inv);
            assert_eq!(f.len(), expect, "cpu {cpu}");
            if expect == 1 {
                let nodes = 2.0 * 0.192 * 1.115 * 730.0;
                assert!((f[0].monthly_savings - (73.0 + nodes)).abs() < 0.02);
                assert!(
                    f[0].cost_drivers
                        .iter()
                        .any(|d| d.detail.as_deref() == Some("m5.xlarge"))
                );
            }
        }
    }

    #[test]
    fn a_bursting_node_keeps_the_cluster_off_the_idle_list() {
        let mut inv = Inventory::empty(now());
        inv.eks_clusters = vec![cluster("1.34", 1)];
        let mut n = instance("i-n1", "m5.xlarge");
        n.tags = tags(&[
            ("eks:cluster-name", "dev-sandbox"),
            ("eks:nodegroup-name", "ng-default"),
        ]);
        inv.instances.push(n);
        let mut cpu = |kind, f: fn(i64) -> f64| {
            let id = metric_query_id(kind, "i-n1");
            inv.metrics.insert(ACCT, REGION, hourly(&id, 336, f));
        };
        cpu(MetricKind::Ec2CpuUtilization, |_| 1.5);
        // A nightly batch job.
        cpu(
            MetricKind::Ec2CpuPeak,
            |h| if h % 24 == 2 { 85.0 } else { 2.0 },
        );
        assert!(run(&IdleEksCluster, &inv).is_empty());
    }

    #[test]
    fn extended_support_is_flagged() {
        let mut inv = Inventory::empty(now());
        inv.eks_clusters = vec![cluster("1.29", 3)];
        let f = run(&EksExtendedSupport, &inv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].monthly_savings, 365.0);
        assert_eq!(parse_version("1.30"), Some((1, 30)));
        // 1.29 left standard support in 2025, before this cluster was created: the surcharge
        // started at creation.
        assert_eq!(f[0].cost_since, days_ago(80));
        assert_eq!(f[0].cost_drivers[0].family, UsageFamily::EksExtendedSupport);
    }

    #[test]
    fn version_lifecycle_and_upgrade_policy_decide_extended_support() {
        use chrono::TimeZone;
        let mut c = cluster("1.32", 3);
        c.created_at = days_ago(700);
        c.version_lifecycle = Some(crate::model::EksVersionLifecycle {
            version: "1.32".into(),
            status: Some("EXTENDED_SUPPORT".into()),
            end_of_standard_support: Some(Utc.with_ymd_and_hms(2026, 3, 23, 0, 0, 0).unwrap()),
            end_of_extended_support: None,
        });
        let mut inv = Inventory::empty(now());
        inv.eks_clusters = vec![c.clone()];
        let f = run(&EksExtendedSupport, &inv);
        assert_eq!(f.len(), 1);
        assert_eq!(
            f[0].cost_since,
            Some(Utc.with_ymd_and_hms(2026, 3, 23, 0, 0, 0).unwrap()),
            "surcharge starts at end of standard support, not at cluster creation"
        );

        // Auto-upgrade policy: never billed extended support.
        c.support_type = Some("STANDARD".into());
        inv.eks_clusters = vec![c.clone()];
        assert!(run(&EksExtendedSupport, &inv).is_empty());

        // A version still in standard support per DescribeClusterVersions.
        c.support_type = None;
        c.version_lifecycle.as_mut().unwrap().status = Some("STANDARD_SUPPORT".into());
        inv.eks_clusters = vec![c];
        assert!(run(&EksExtendedSupport, &inv).is_empty());
    }

    #[test]
    fn calendar_is_evaluated_at_scan_time() {
        // 1.33 left standard support on 2026-07-29: not extended in May, extended in December.
        let mut inv = Inventory::empty(now());
        inv.eks_clusters = vec![cluster("1.33", 1)];
        assert_eq!(run(&EksExtendedSupport, &inv).len(), 1);
        let may = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 5, 1, 0, 0, 0).unwrap();
        let p = PriceTable::embedded();
        let t = Thresholds::default();
        let f = EksExtendedSupport.detect(&DetectContext {
            inventory: &inv,
            pricing: &p,
            thresholds: &t,
            now: may,
        });
        assert!(f.is_empty());
    }
}
