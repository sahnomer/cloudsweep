//! EC2/RDS rightsizing (idle / oversized by CPU p95), Graviton suggestions, and
//! old-generation instance families.

use super::stats::{max, percentile};
use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::{DbInstance, Instance, MetricKind};
use crate::usage::UsageFamily;

const SIZES: &[&str] = &[
    "nano", "micro", "small", "medium", "large", "xlarge", "2xlarge", "4xlarge", "8xlarge",
    "12xlarge", "16xlarge", "24xlarge",
];

/// `m5.xlarge` -> `("m5", "xlarge")`; `db.r5.large` -> `("r5", "large")`.
pub fn split_type(t: &str) -> Option<(&str, &str)> {
    t.strip_prefix("db.").unwrap_or(t).split_once('.')
}

/// The next size down (`xlarge` -> `large`).
pub fn smaller_size(size: &str) -> Option<&'static str> {
    let i = SIZES.iter().position(|s| *s == size)?;
    i.checked_sub(1).map(|j| SIZES[j])
}

/// Current Graviton family for an x86 family, if one exists.
pub fn graviton_family(family: &str) -> Option<&'static str> {
    let class_end = family.find(|c: char| c.is_ascii_digit())?;
    let suffix = family[class_end..].trim_start_matches(|c: char| c.is_ascii_digit());
    if suffix.contains('g') {
        return None; // already Graviton: m6g, c7gn, r6gd, t4g, ...
    }
    match &family[..class_end] {
        "t" => Some("t4g"),
        "m" => Some("m7g"),
        "c" => Some("c7g"),
        "r" => Some("r7g"),
        _ => None,
    }
}

/// Previous-generation family -> current x86 equivalent.
pub fn current_generation(family: &str, rds: bool) -> Option<&'static str> {
    if rds {
        return match family {
            "t2" => Some("t3"),
            "m3" | "m4" => Some("m6i"),
            "r3" | "r4" => Some("r5"),
            _ => None,
        };
    }
    match family {
        "t1" | "t2" => Some("t3"),
        "m1" | "m2" | "m3" | "m4" => Some("m6i"),
        "c1" | "c3" | "c4" => Some("c6i"),
        "r3" | "r4" => Some("r6i"),
        "i2" => Some("i3"),
        _ => None,
    }
}

fn join_type(family: &str, size: &str, rds: bool) -> String {
    if rds {
        format!("db.{family}.{size}")
    } else {
        format!("{family}.{size}")
    }
}

/// Engines with Graviton support on RDS.
fn rds_engine_supports_graviton(engine: &str) -> bool {
    ["mysql", "postgres", "mariadb", "aurora"]
        .iter()
        .any(|e| engine.starts_with(e))
}

const EC2_CPU: (MetricKind, MetricKind) = (MetricKind::Ec2CpuUtilization, MetricKind::Ec2CpuPeak);
const RDS_CPU: (MetricKind, MetricKind) = (MetricKind::RdsCpuUtilization, MetricKind::RdsCpuPeak);

#[derive(Debug, Clone, PartialEq)]
struct CpuProfile {
    /// p95 of the hourly averages.
    p95: f64,
    /// Highest datapoint seen, or the highest hourly average when `peak_measured` is false.
    peak: f64,
    peak_measured: bool,
    hours: usize,
}

impl CpuProfile {
    fn evidence(&self) -> String {
        format!(
            "CPU p95 {:.1}% (hourly average), {} {:.1}%, over {} hourly datapoints",
            self.p95,
            if self.peak_measured {
                "peak"
            } else {
                "highest hourly average"
            },
            self.peak,
            self.hours
        )
    }

    /// `high` only with a full window *and* a measured peak: averages alone hide bursts.
    fn confidence(&self, ctx: &DetectContext<'_>, high: Confidence) -> Confidence {
        let c = coverage_confidence(ctx, self.hours, high);
        if self.peak_measured {
            c
        } else {
            c.min(Confidence::Medium)
        }
    }
}

fn cpu_profile(
    ctx: &DetectContext<'_>,
    acct: &str,
    region: &str,
    (average, peak): (MetricKind, MetricKind),
    id: &str,
) -> Option<CpuProfile> {
    let values = ctx.metric(acct, region, average, id)?.values();
    if values.len() < ctx.thresholds.min_metric_hours {
        return None;
    }
    let measured = ctx
        .metric(acct, region, peak, id)
        .and_then(|s| max(&s.values()));
    let highest_average = max(&values)?;
    Some(CpuProfile {
        p95: percentile(&values, 95.0)?,
        peak: measured.map_or(highest_average, |m| m.max(highest_average)),
        peak_measured: measured.is_some(),
        hours: values.len(),
    })
}

/// Coverage-based confidence: full lookback window -> high.
fn coverage_confidence(ctx: &DetectContext<'_>, hours: usize, high: Confidence) -> Confidence {
    let window = (ctx.thresholds.lookback_days * 24) as usize;
    if hours * 10 >= window * 9 {
        high
    } else {
        high.min(Confidence::Medium)
    }
}

/// Cheapest priced downsizing target: Graviton one size down, else same family one size down.
fn downsize_target(
    ctx: &DetectContext<'_>,
    region: &str,
    current: &str,
    rds: bool,
    graviton_ok: bool,
    multi_az: bool,
) -> Option<(String, f64)> {
    let (family, size) = split_type(current)?;
    let smaller = smaller_size(size)?;
    let mut candidates = Vec::new();
    if graviton_ok && let Some(g) = graviton_family(family) {
        candidates.push(join_type(g, smaller, rds));
    }
    candidates.push(join_type(family, smaller, rds));
    candidates.into_iter().find_map(|t| {
        let price = if rds {
            ctx.pricing.rds_monthly(region, &t, multi_az)
        } else {
            ctx.pricing.ec2_monthly(region, &t)
        }?;
        Some((t, price))
    })
}

// ---------------------------------------------------------------------------------------------

/// Idle or oversized stand-alone EC2 instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ec2Rightsizing;

impl Ec2Rightsizing {
    fn instance_ref(i: &Instance) -> ResourceRef {
        ResourceRef {
            kind: ResourceKind::Ec2Instance,
            id: i.instance_id.clone(),
            account_id: i.account_id.clone(),
            region: i.region.clone(),
            name: i.name().map(str::to_owned),
            created: i.launch_time,
        }
    }
}

impl Detector for Ec2Rightsizing {
    fn id(&self) -> &'static str {
        "ec2-rightsizing"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::Ec2Instance]
    }

    fn summary(&self) -> &'static str {
        "Running EC2 instances idle or oversized by 14-day CPU p95 and peak (with Graviton targets)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .instances
            .iter()
            .filter(|i| i.state == "running")
            // ASG / EKS members are sized at the group level (see idle-eks-cluster).
            .filter(|i| i.autoscaling_group().is_none() && i.eks_cluster().is_none())
            .filter_map(|i| {
                let cpu = cpu_profile(ctx, &i.account_id, &i.region, EC2_CPU, &i.instance_id)?;
                let cost = ctx.pricing.ec2_monthly(&i.region, &i.instance_type)?;
                let t = ctx.thresholds;
                let windows = i
                    .platform_details
                    .as_deref()
                    .is_some_and(|p| p.contains("Windows"));
                let b = FindingBuilder::new(self.id(), Self::instance_ref(i), String::new())
                    .evidence(cpu.evidence())
                    .evidence(format!("{} at {}/mo on-demand", i.instance_type, fmt_usd(cost)))
                    .driver(CostDriver::with_detail(UsageFamily::Ec2Instance, &i.instance_type))
                    .tags(&i.tags);

                if cpu.p95 <= t.cpu_idle_p95 && cpu.peak <= t.cpu_idle_peak {
                    let mut f = b
                        .explanation(
                            "CPU has stayed near zero for the whole window, bursts included: the instance does no \
                             meaningful work. Stopping it removes the compute charge; EBS storage \
                             is still billed until the volumes are deleted.",
                        )
                        .cost(cost, cost)
                        .confidence(cpu.confidence(ctx, Confidence::High))
                        .risk(Risk::Medium)
                        .remediation(
                            "Create an AMI backup, then stop (later terminate) the instance",
                            vec![Action::StopInstance {
                                instance_id: i.instance_id.clone(),
                                ami_backup: true,
                            }],
                        )
                        .note("Memory, disk and network are not considered: check them for batch or cache hosts.")
                        .build();
                    f.title = format!(
                        "Idle EC2 instance {} ({}) costs {}/mo",
                        i.instance_id,
                        i.instance_type,
                        fmt_usd(cost)
                    );
                    return Some(f);
                }
                if cpu.p95 <= t.cpu_oversized_p95 && cpu.peak <= t.cpu_oversized_peak {
                    let (target, new_cost) =
                        downsize_target(ctx, &i.region, &i.instance_type, false, !windows, false)?;
                    let graviton = split_type(&target)
                        .is_some_and(|(f, _)| f.ends_with('g'));
                    let mut b = b
                        .explanation(format!(
                            "CPU p95 stays under {:.0}%: the workload fits in half the vCPUs.{}",
                            t.cpu_oversized_p95,
                            if graviton {
                                " The target is Graviton (arm64), which is also ~20% cheaper per vCPU."
                            } else {
                                ""
                            }
                        ))
                        .cost(cost, cost - new_cost)
                        .confidence(cpu.confidence(ctx, Confidence::Medium))
                        .risk(if graviton { Risk::Medium } else { Risk::Low })
                        .remediation(
                            format!("Resize {} -> {target}", i.instance_type),
                            vec![Action::ChangeInstanceType {
                                instance_id: i.instance_id.clone(),
                                current_type: i.instance_type.clone(),
                                target_type: target.clone(),
                            }],
                        )
                        .note("Resizing requires a stop/start (brief downtime).")
                        .note("Memory utilisation needs the CloudWatch agent; verify headroom before resizing.");
                    if graviton {
                        b = b.note("Graviton requires arm64 builds of the AMI, binaries and container images.");
                    }
                    let mut f = b.build();
                    f.title = format!(
                        "Oversized EC2 instance {} ({} -> {target}) saves {}/mo",
                        i.instance_id,
                        i.instance_type,
                        fmt_usd(cost - new_cost)
                    );
                    return Some(f);
                }
                None
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------

/// Idle or oversized RDS instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct RdsRightsizing;

impl RdsRightsizing {
    fn db_ref(d: &DbInstance) -> ResourceRef {
        ResourceRef {
            kind: ResourceKind::RdsInstance,
            id: d.db_instance_identifier.clone(),
            account_id: d.account_id.clone(),
            region: d.region.clone(),
            name: None,
            created: d.create_time,
        }
    }
}

impl Detector for RdsRightsizing {
    fn id(&self) -> &'static str {
        "rds-rightsizing"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::RdsInstance]
    }

    fn summary(&self) -> &'static str {
        "RDS instances with no connections, or CPU p95 and peak low enough to downsize (Graviton targets)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .db_instances
            .iter()
            .filter(|d| d.status == "available")
            .filter_map(|d| {
                let id = &d.db_instance_identifier;
                let cpu = cpu_profile(ctx, &d.account_id, &d.region, RDS_CPU, id)?;
                let max_conn = ctx
                    .metric(&d.account_id, &d.region, MetricKind::RdsDatabaseConnections, id)
                    .and_then(|s| max(&s.values()));
                let cost = ctx.pricing.rds_monthly(&d.region, &d.class, d.multi_az)?;
                let t = ctx.thresholds;
                let b = FindingBuilder::new(self.id(), Self::db_ref(d), String::new())
                    .evidence(cpu.evidence())
                    .evidence(format!(
                        "{} {}{} at {}/mo",
                        d.class,
                        d.engine,
                        if d.multi_az { " Multi-AZ" } else { "" },
                        fmt_usd(cost)
                    ))
                    .driver(CostDriver::with_detail(UsageFamily::RdsInstance, &d.class))
                    .tags(&d.tags);

                if max_conn == Some(0.0) {
                    let mut f = b
                        .evidence(format!("0 database connections in {} days", t.lookback_days))
                        .explanation("Nobody has connected to this database during the whole window.")
                        .cost(cost, cost)
                        .confidence(cpu.confidence(ctx, Confidence::High))
                        .risk(Risk::High)
                        .remediation(
                            "Take a final snapshot and stop (or delete) the instance",
                            vec![Action::StopDbInstance {
                                db_instance_id: id.clone(),
                            }],
                        )
                        .note("A stopped RDS instance restarts automatically after 7 days; delete with a final snapshot for long-term savings.")
                        .build();
                    f.title = format!(
                        "Idle RDS instance {id} (0 connections) costs {}/mo",
                        fmt_usd(cost)
                    );
                    return Some(f);
                }
                if cpu.p95 <= t.cpu_oversized_p95 && cpu.peak <= t.cpu_oversized_peak {
                    let graviton_ok = rds_engine_supports_graviton(&d.engine);
                    let (target, new_cost) =
                        downsize_target(ctx, &d.region, &d.class, true, graviton_ok, d.multi_az)?;
                    let mut f = b
                        .explanation(format!(
                            "CPU p95 stays under {:.0}%; one size down halves vCPU and memory.",
                            t.cpu_oversized_p95
                        ))
                        .cost(cost, cost - new_cost)
                        .confidence(cpu.confidence(ctx, Confidence::Medium))
                        .risk(Risk::Medium)
                        .remediation(
                            format!("Modify the instance class {} -> {target}", d.class),
                            vec![Action::ModifyDbInstanceClass {
                                db_instance_id: id.clone(),
                                target_class: target.clone(),
                            }],
                        )
                        .note("Check FreeableMemory and buffer/cache hit ratio before downsizing: databases are often memory-bound.")
                        .note("Applied in the next maintenance window unless --apply-immediately.")
                        .build();
                    f.title = format!(
                        "Oversized RDS instance {id} ({} -> {target}) saves {}/mo",
                        d.class,
                        fmt_usd(cost - new_cost)
                    );
                    return Some(f);
                }
                None
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------

/// Previous-generation instance families: pay more for less.
#[derive(Debug, Default, Clone, Copy)]
pub struct OldGenerationInstance;

impl OldGenerationInstance {
    fn finding(
        &self,
        resource: ResourceRef,
        m: Migration<'_>,
        action: Action,
        driver: CostDriver,
    ) -> Finding {
        let Migration {
            current,
            target,
            cost,
            new_cost,
        } = m;
        let mut f = FindingBuilder::new(self.id(), resource, String::new())
            .explanation(
                "Previous-generation families cost the same or more than current ones and are \
                 slower (older CPUs, no Nitro). Moving is usually a free performance upgrade.",
            )
            .evidence(format!("{current} is a previous-generation type"))
            .evidence(format!(
                "{target} costs {}/mo vs {}/mo",
                fmt_usd(new_cost),
                fmt_usd(cost)
            ))
            .cost(cost, cost - new_cost)
            .confidence(Confidence::High)
            .risk(Risk::Low)
            .remediation(format!("Move {current} -> {target}"), vec![action])
            .note("Nitro types need ENA and NVMe drivers in the AMI (standard on current AMIs).")
            .driver(driver)
            .build();
        f.title = format!(
            "Previous-generation {current} on {} -> {target} saves {}/mo",
            f.resource.id,
            fmt_usd(cost - new_cost)
        );
        f
    }
}

/// A previous-generation type and its replacement, with monthly costs.
#[derive(Debug, Clone, Copy)]
struct Migration<'a> {
    current: &'a str,
    target: &'a str,
    cost: f64,
    new_cost: f64,
}

impl Detector for OldGenerationInstance {
    fn id(&self) -> &'static str {
        "old-generation-instance"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::Ec2Instance, UsageFamily::RdsInstance]
    }

    fn summary(&self) -> &'static str {
        "EC2/RDS on previous-generation families (t2, m4, c4, r4, ...)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let mut out = Vec::new();
        for i in ctx
            .inventory
            .instances
            .iter()
            .filter(|i| i.state == "running" || i.state == "stopped")
        {
            let Some((family, size)) = split_type(&i.instance_type) else {
                continue;
            };
            let Some(next) = current_generation(family, false) else {
                continue;
            };
            let target = join_type(next, size, false);
            let (Some(cost), Some(new_cost)) = (
                ctx.pricing.ec2_monthly(&i.region, &i.instance_type),
                ctx.pricing.ec2_monthly(&i.region, &target),
            ) else {
                continue;
            };
            // A stopped instance only bills EBS; the move is still worth noting at $0.
            let (cost, new_cost) = if i.state == "running" {
                (cost, new_cost)
            } else {
                (0.0, 0.0)
            };
            let mut f = self.finding(
                Ec2Rightsizing::instance_ref(i),
                Migration {
                    current: &i.instance_type,
                    target: &target,
                    cost,
                    new_cost,
                },
                Action::ChangeInstanceType {
                    instance_id: i.instance_id.clone(),
                    current_type: i.instance_type.clone(),
                    target_type: target.clone(),
                },
                CostDriver::with_detail(UsageFamily::Ec2Instance, &i.instance_type),
            );
            if let Some(g) = graviton_family(family)
                && let Some(gp) = ctx
                    .pricing
                    .ec2_monthly(&i.region, &join_type(g, size, false))
                && i.state == "running"
            {
                f.remediation.notes.push(format!(
                    "Graviton alternative {}: {}/mo (saves {}/mo) if the workload runs on arm64.",
                    join_type(g, size, false),
                    fmt_usd(gp),
                    fmt_usd(cost - gp)
                ));
            }
            f.tags = i.tags.clone();
            out.push(f);
        }
        for d in ctx
            .inventory
            .db_instances
            .iter()
            .filter(|d| d.status == "available")
        {
            let Some((family, size)) = split_type(&d.class) else {
                continue;
            };
            let Some(next) = current_generation(family, true) else {
                continue;
            };
            let target = join_type(next, size, true);
            let (Some(cost), Some(new_cost)) = (
                ctx.pricing.rds_monthly(&d.region, &d.class, d.multi_az),
                ctx.pricing.rds_monthly(&d.region, &target, d.multi_az),
            ) else {
                continue;
            };
            let mut f = self.finding(
                RdsRightsizing::db_ref(d),
                Migration {
                    current: &d.class,
                    target: &target,
                    cost,
                    new_cost,
                },
                Action::ModifyDbInstanceClass {
                    db_instance_id: d.db_instance_identifier.clone(),
                    target_class: target.clone(),
                },
                CostDriver::with_detail(UsageFamily::RdsInstance, &d.class),
            );
            f.tags = d.tags.clone();
            out.push(f);
        }
        out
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
    fn type_helpers() {
        assert_eq!(split_type("m5.xlarge"), Some(("m5", "xlarge")));
        assert_eq!(split_type("db.r5.large"), Some(("r5", "large")));
        assert_eq!(smaller_size("2xlarge"), Some("xlarge"));
        assert_eq!(smaller_size("nano"), None);
        assert_eq!(graviton_family("m5"), Some("m7g"));
        assert_eq!(graviton_family("m5a"), Some("m7g"));
        assert_eq!(graviton_family("t3"), Some("t4g"));
        assert_eq!(graviton_family("m7g"), None);
        assert_eq!(graviton_family("i3"), None);
        assert_eq!(current_generation("m4", false), Some("m6i"));
        assert_eq!(current_generation("m5", false), None);
    }

    fn with_cpu(inv: &mut Inventory, id: &str, pct: f64) {
        inv.metrics.insert(
            ACCT,
            REGION,
            hourly(
                &crate::model::metric_query_id(MetricKind::Ec2CpuUtilization, id),
                14 * 24,
                |h| if h % 50 == 0 { pct * 2.0 } else { pct },
            ),
        );
    }

    /// One hour with a burst to `peak`, otherwise flat.
    fn with_peak(inv: &mut Inventory, kind: MetricKind, id: &str, peak: f64) {
        inv.metrics.insert(
            ACCT,
            REGION,
            hourly(&crate::model::metric_query_id(kind, id), 14 * 24, |h| {
                if h == 100 { peak } else { 1.5 }
            }),
        );
    }

    #[test]
    fn low_average_with_bursts_is_not_idle() {
        // A small self-hosted database: 0.5% on average, 40% when it is queried.
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-db", "t3.small")];
        with_cpu(&mut inv, "i-db", 0.5);
        with_peak(&mut inv, MetricKind::Ec2CpuPeak, "i-db", 40.0);
        let f = run(&Ec2Rightsizing, &inv);
        assert_eq!(f.len(), 1);
        assert!(f[0].title.starts_with("Oversized"), "{}", f[0].title);
        assert!(
            !f[0]
                .remediation
                .actions
                .iter()
                .any(|a| matches!(a, Action::StopInstance { .. }))
        );

        // 90% would not fit in half the vCPUs either: nothing to recommend.
        with_peak(&mut inv, MetricKind::Ec2CpuPeak, "i-db", 90.0);
        assert!(run(&Ec2Rightsizing, &inv).is_empty());
    }

    #[test]
    fn idle_without_a_measured_peak_is_only_medium_confidence() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-idle", "m5.xlarge")];
        with_cpu(&mut inv, "i-idle", 1.0);
        let f = run(&Ec2Rightsizing, &inv);
        assert_eq!(f[0].confidence, Confidence::Medium);
        assert!(f[0].evidence[0].contains("highest hourly average"));
    }

    #[test]
    fn idle_instance_is_stopped_with_ami() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-idle", "m5.xlarge")];
        with_cpu(&mut inv, "i-idle", 1.0);
        with_peak(&mut inv, MetricKind::Ec2CpuPeak, "i-idle", 4.0);
        let f = run(&Ec2Rightsizing, &inv);
        assert_eq!(f.len(), 1);
        assert!(f[0].title.starts_with("Idle EC2 instance i-idle"));
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].monthly_savings, f[0].monthly_cost);
    }

    #[test]
    fn oversized_instance_gets_graviton_target() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-big", "m5.2xlarge")];
        with_cpu(&mut inv, "i-big", 15.0);
        let f = run(&Ec2Rightsizing, &inv);
        assert_eq!(f.len(), 1);
        assert!(matches!(
            &f[0].remediation.actions[0],
            Action::ChangeInstanceType { target_type, .. } if target_type == "m7g.xlarge"
        ));
        assert!(f[0].monthly_savings > 0.0);
    }

    #[test]
    fn busy_and_asg_instances_are_skipped() {
        let mut inv = Inventory::empty(now());
        let mut asg = instance("i-asg", "m5.xlarge");
        asg.tags = tags(&[("aws:autoscaling:groupName", "web")]);
        inv.instances = vec![instance("i-busy", "m5.xlarge"), asg];
        with_cpu(&mut inv, "i-busy", 70.0);
        with_cpu(&mut inv, "i-asg", 1.0);
        assert!(run(&Ec2Rightsizing, &inv).is_empty());
    }

    #[test]
    fn too_little_data_is_skipped() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-new", "m5.xlarge")];
        inv.metrics.insert(
            ACCT,
            REGION,
            hourly(
                &crate::model::metric_query_id(MetricKind::Ec2CpuUtilization, "i-new"),
                10,
                |_| 1.0,
            ),
        );
        assert!(run(&Ec2Rightsizing, &inv).is_empty());
    }

    #[test]
    fn old_generation_suggests_current_and_graviton() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-old", "c4.xlarge")];
        let f = run(&OldGenerationInstance, &inv);
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("c4.xlarge"));
        assert!(f[0].title.contains("c6i.xlarge"));
        assert!(
            f[0].remediation
                .notes
                .iter()
                .any(|n| n.contains("c7g.xlarge"))
        );
    }
}
