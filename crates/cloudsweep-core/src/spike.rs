//! Bill-spike explainer.
//!
//! Given Cost Explorer data for two periods, rank the `(service, usage type)` lines by how
//! much they grew, and link each one to detector findings that bill to the same usage family
//! in the same region:
//!
//! `+$1,240 EUW1-NatGateway-Bytes in eu-west-1 -> NAT gateway nat-0abc processes ~26 TB/mo
//! with no S3 gateway endpoint in vpc-123`

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::finding::{Finding, fmt_delta, fmt_usd, round_cents};
use crate::model::{CostPeriod, CostReport};
use crate::usage::{ParsedUsage, UsageFamily, parse_usage_type};

/// Periods whose lengths differ by more than this are compared as 30-day run rates.
const NORMALIZE_DAYS_TOLERANCE: i64 = 3;
/// Deltas smaller than this are noise.
const MIN_DELTA: f64 = 1.0;
/// Finding estimates come from an approximate price table: waste estimated to be in the
/// baseline may exceed the baseline bill by this much before the bill is taken as proof that
/// some of it was not there yet.
const ESTIMATE_TOLERANCE: f64 = 0.10;
/// Explaining at least this share of the delta counts as explaining all of it.
const FULL_SHARE: f64 = 0.9;
/// Explaining less than this share of the delta (or less than `MIN_DELTA`) is nothing.
const NOISE_SHARE: f64 = 0.05;

/// Which detectors can explain each usage family (from [`crate::detectors::Detector::covers`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    by_family: BTreeMap<UsageFamily, Vec<&'static str>>,
}

impl Coverage {
    pub fn add(&mut self, family: UsageFamily, detector: &'static str) {
        let v = self.by_family.entry(family).or_default();
        if !v.contains(&detector) {
            v.push(detector);
        }
    }

    pub fn detectors(&self, family: UsageFamily) -> &[&'static str] {
        self.by_family.get(&family).map_or(&[], Vec::as_slice)
    }

    /// Every family is covered (for callers that do not know the registry).
    pub fn assume_all() -> Self {
        let mut c = Self::default();
        c.add(UsageFamily::Other, "*");
        c
    }

    fn covers(&self, family: UsageFamily) -> bool {
        self.by_family.contains_key(&family) || self.by_family.contains_key(&UsageFamily::Other)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeriodSummary {
    pub start: NaiveDate,
    pub end: NaiveDate,
    pub total: f64,
    pub estimated: bool,
}

/// When a linked finding's cost started, relative to the two periods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostTiming {
    /// Billed for the whole baseline period.
    InBaseline,
    /// Started during the baseline period (partly in the baseline).
    StartedInBaseline,
    /// Started in the current period: entirely new.
    New,
    /// Start unknown.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedFinding {
    pub finding_id: String,
    pub detector: String,
    pub resource_id: String,
    /// Short label (load balancer name instead of ARN).
    pub resource_label: String,
    pub title: String,
    pub monthly_savings: f64,
    /// Monthly waste this finding bills on the driver's usage type.
    pub monthly_amount: f64,
    /// When that cost started (finding `cost_since`, or resource creation for resources
    /// billed by existence).
    pub cost_since: Option<DateTime<Utc>>,
    pub timing: CostTiming,
}

/// How far the linked findings explain a driver's increase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Attribution {
    /// Waste that is new (or grew) covers the whole increase.
    Explained,
    /// Waste grew, but covers only part of the increase (`explained_amount`).
    Partial,
    /// The linked waste was already fully billed in the baseline period.
    Predates,
    /// Detectors cover this usage family but found no waste.
    NoWasteFound,
    /// No detector covers this usage type: the increase is unexplained.
    NoDetector,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpikeDriver {
    pub rank: usize,
    pub service: String,
    pub usage_type: String,
    pub region: Option<String>,
    pub family: UsageFamily,
    pub baseline: f64,
    pub current: f64,
    pub delta: f64,
    pub delta_pct: Option<f64>,
    pub linked_findings: Vec<LinkedFinding>,
    pub attribution: Attribution,
    /// Part of `delta` the linked waste accounts for.
    pub explained_amount: f64,
    /// `Explained` or `Partial`.
    pub attributed: bool,
    pub explanation: String,
    /// Where to look next, for drivers no finding explains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpikeReport {
    pub baseline: PeriodSummary,
    pub current: PeriodSummary,
    pub delta: f64,
    /// Both periods were scaled to a 30-day run rate (partial month).
    pub normalized: bool,
    pub drivers: Vec<SpikeDriver>,
}

impl SpikeReport {
    pub fn headline(&self) -> String {
        format!(
            "Bill {} ({} -> {}) between {} and {}",
            fmt_delta(self.delta),
            fmt_usd(self.baseline.total),
            fmt_usd(self.current.total),
            self.baseline.start,
            self.current.start,
        )
    }
}

fn summarize(p: &CostPeriod, factor: f64) -> PeriodSummary {
    PeriodSummary {
        start: p.start,
        end: p.end,
        total: round_cents(p.total() * factor),
        estimated: p.estimated,
    }
}

fn aggregate(p: &CostPeriod, factor: f64) -> BTreeMap<(&str, &str), f64> {
    let mut m = BTreeMap::new();
    for l in &p.lines {
        *m.entry((l.service.as_str(), l.usage_type.as_str()))
            .or_insert(0.0) += l.amount * factor;
    }
    m
}

/// The finding's driver that bills on `usage`, if any.
fn matching_driver<'a>(
    f: &'a Finding,
    usage: &ParsedUsage,
) -> Option<&'a crate::finding::CostDriver> {
    if let Some(region) = &usage.region
        && &f.resource.region != region
    {
        return None;
    }
    f.cost_drivers.iter().find(|d| {
        d.family == usage.family
            && match (&d.detail, &usage.detail) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    })
}

/// Share of `[start, end)` during which a cost that started at `since` was billed.
fn active_share(since: DateTime<Utc>, start: NaiveDate, end: NaiveDate) -> f64 {
    let (s, e) = (
        start.and_hms_opt(0, 0, 0).expect("midnight").and_utc(),
        end.and_hms_opt(0, 0, 0).expect("midnight").and_utc(),
    );
    if since <= s {
        1.0
    } else if since >= e {
        0.0
    } else {
        (e - since).num_seconds() as f64 / (e - s).num_seconds().max(1) as f64
    }
}

/// Explained part of one driver's increase.
struct Assessment {
    explained: f64,
    attribution: Attribution,
}

/// Estimate how much of `after - before` the linked waste accounts for.
///
/// Each finding's monthly waste `w` on this line is scaled by the share of each period it
/// was billed in (from `cost_since`). With an unknown start, its share of the line is assumed
/// constant (`w * before / after` in the baseline). The line itself bounds both sides: waste
/// cannot exceed what the line billed, so when the waste we would place in the baseline
/// exceeds the baseline bill, the bill wins and the difference is waste that grew.
fn assess(linked: &[LinkedFinding], shares: &[(f64, f64)], before: f64, after: f64) -> Assessment {
    let delta = after - before;
    let w_base: f64 = linked
        .iter()
        .zip(shares)
        .map(|(l, (b, _))| l.monthly_amount * b)
        .sum();
    let w_cur: f64 = linked
        .iter()
        .zip(shares)
        .map(|(l, (_, c))| l.monthly_amount * c)
        .sum();
    let w_base = if w_base > before * (1.0 + ESTIMATE_TOLERANCE) {
        before
    } else {
        w_base
    };
    let w_cur = w_cur.min(after);
    let explained = (w_cur - w_base).clamp(0.0, delta.max(0.0));
    let attribution = if explained < MIN_DELTA.max(NOISE_SHARE * delta) {
        Attribution::Predates
    } else if explained >= FULL_SHARE * delta {
        Attribution::Explained
    } else {
        Attribution::Partial
    };
    Assessment {
        explained: if attribution == Attribution::Predates {
            0.0
        } else {
            explained
        },
        attribution,
    }
}

/// Compare the last two periods of `costs` and explain the top `top_n` increases.
pub fn explain(
    costs: &CostReport,
    findings: &[Finding],
    coverage: &Coverage,
    top_n: usize,
) -> Option<SpikeReport> {
    let n = costs.periods.len();
    if n < 2 {
        return None;
    }
    let (base, cur) = (&costs.periods[n - 2], &costs.periods[n - 1]);
    let normalized = (base.days() - cur.days()).abs() > NORMALIZE_DAYS_TOLERANCE;
    let (fb, fc) = if normalized {
        (30.0 / base.days() as f64, 30.0 / cur.days() as f64)
    } else {
        (1.0, 1.0)
    };
    let (b, c) = (aggregate(base, fb), aggregate(cur, fc));

    let mut deltas: Vec<((&str, &str), f64, f64)> = c
        .keys()
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|k| {
            (
                *k,
                b.get(k).copied().unwrap_or(0.0),
                c.get(k).copied().unwrap_or(0.0),
            )
        })
        .filter(|(_, before, after)| after - before >= MIN_DELTA)
        .collect();
    deltas.sort_by(|x, y| (y.2 - y.1).total_cmp(&(x.2 - x.1)).then(x.0.cmp(&y.0)));

    let drivers = deltas
        .into_iter()
        .take(top_n)
        .enumerate()
        .map(|(i, ((service, usage_type), before, after))| {
            let usage = parse_usage_type(service, usage_type);
            let mut rows: Vec<(LinkedFinding, (f64, f64))> = findings
                .iter()
                .filter_map(|f| {
                    let d = matching_driver(f, &usage)?;
                    let since = f.cost_since.or_else(|| {
                        usage
                            .family
                            .is_existence_billed()
                            .then_some(f.resource.created)
                            .flatten()
                    });
                    let (timing, shares) = match since {
                        Some(t) => {
                            let sb = active_share(t, base.start, base.end);
                            let sc = active_share(t, cur.start, cur.end);
                            let timing = if sb >= 1.0 {
                                CostTiming::InBaseline
                            } else if sb > 0.0 {
                                CostTiming::StartedInBaseline
                            } else {
                                CostTiming::New
                            };
                            (timing, (sb, sc))
                        }
                        // Unknown start: assume a constant share of the line.
                        None => (
                            CostTiming::Unknown,
                            (if after > 0.0 { before / after } else { 0.0 }, 1.0),
                        ),
                    };
                    Some((
                        LinkedFinding {
                            finding_id: f.id.clone(),
                            detector: f.detector.clone(),
                            resource_id: f.resource.id.clone(),
                            resource_label: crate::render::display_resource(f),
                            title: f.title.clone(),
                            monthly_savings: f.monthly_savings,
                            monthly_amount: round_cents(f.amount_on(d)),
                            cost_since: since,
                            timing,
                        },
                        shares,
                    ))
                })
                .collect();
            // New waste first, then by amount.
            let rank = |t: CostTiming| match t {
                CostTiming::New => 0,
                CostTiming::StartedInBaseline => 1,
                CostTiming::Unknown => 2,
                CostTiming::InBaseline => 3,
            };
            rows.sort_by(|(a, _), (b, _)| {
                rank(a.timing)
                    .cmp(&rank(b.timing))
                    .then(b.monthly_amount.total_cmp(&a.monthly_amount))
                    .then(a.finding_id.cmp(&b.finding_id))
            });
            let (linked, shares): (Vec<LinkedFinding>, Vec<(f64, f64)>) = rows.into_iter().unzip();
            let delta = after - before;
            let (attribution, explained) = if linked.is_empty() {
                if coverage.covers(usage.family) && usage.family != UsageFamily::Other {
                    (Attribution::NoWasteFound, 0.0)
                } else {
                    (Attribution::NoDetector, 0.0)
                }
            } else {
                let a = assess(&linked, &shares, before, after);
                (a.attribution, a.explained)
            };
            let hint = matches!(
                attribution,
                Attribution::NoDetector | Attribution::NoWasteFound | Attribution::Predates
            )
            .then(|| crate::hints::hint_for(service, usage_type))
            .flatten()
            .map(|h| format!("{}: {}", h.label, h.check));
            let region = usage.region.clone();
            let explanation = explanation(&Ctx {
                usage_type,
                region: region.as_deref(),
                family: usage.family,
                delta,
                linked: &linked,
                attribution,
                explained,
                detectors: coverage.detectors(usage.family),
            });
            SpikeDriver {
                rank: i + 1,
                service: service.to_owned(),
                usage_type: usage_type.to_owned(),
                region,
                family: usage.family,
                baseline: round_cents(before),
                current: round_cents(after),
                delta: round_cents(delta),
                delta_pct: (before > 0.0).then(|| round_cents(delta / before * 100.0)),
                linked_findings: linked,
                attribution,
                explained_amount: round_cents(explained),
                attributed: matches!(attribution, Attribution::Explained | Attribution::Partial),
                explanation,
                hint,
            }
        })
        .collect();

    let (bs, cs) = (summarize(base, fb), summarize(cur, fc));
    Some(SpikeReport {
        delta: round_cents(cs.total - bs.total),
        baseline: bs,
        current: cs,
        normalized,
        drivers,
    })
}

struct Ctx<'a> {
    usage_type: &'a str,
    region: Option<&'a str>,
    family: UsageFamily,
    delta: f64,
    linked: &'a [LinkedFinding],
    attribution: Attribution,
    explained: f64,
    detectors: &'a [&'static str],
}

fn explanation(c: &Ctx<'_>) -> String {
    let place = c.region.map(|r| format!(" in {r}")).unwrap_or_default();
    let head = format!("{} {}{place}", fmt_delta(c.delta), c.usage_type);
    let total: f64 = c.linked.iter().map(|l| l.monthly_amount).sum();
    let new: Vec<&LinkedFinding> = c
        .linked
        .iter()
        .filter(|l| matches!(l.timing, CostTiming::New | CostTiming::StartedInBaseline))
        .collect();
    let old = c
        .linked
        .iter()
        .filter(|l| l.timing == CostTiming::InBaseline)
        .count();
    let more = |shown: usize| {
        let rest = c.linked.len().saturating_sub(shown);
        if rest == 0 {
            String::new()
        } else {
            format!(" (+{rest} more related finding(s))")
        }
    };
    match c.attribution {
        Attribution::NoDetector => format!(
            "{head} ({}): unexplained: no detector covers {}",
            c.family.label(),
            c.usage_type
        ),
        Attribution::NoWasteFound => format!(
            "{head} ({}): not explained: {} found no waste; organic growth, a planned change, or a cause these detectors do not check",
            c.family.label(),
            c.detectors.join(", ")
        ),
        Attribution::Predates => format!(
            "{head}: related waste exists ({} finding(s), {}/mo, e.g. {}) but it was already fully billed in the baseline period, so it does not explain the increase",
            c.linked.len(),
            fmt_usd(total),
            c.linked[0].finding_id
        ),
        Attribution::Explained | Attribution::Partial => {
            let mut s = format!("{head} -> {}", c.linked[0].title);
            if c.attribution == Attribution::Partial {
                s.push_str(&format!(
                    "; waste grew and explains ~{} of the {}",
                    fmt_usd(c.explained.round()).trim_end_matches(".00"),
                    fmt_delta(c.delta)
                ));
            }
            if !new.is_empty() && old > 0 {
                s.push_str(&format!(
                    "; new in this window: {}; {old} older finding(s) were already billed",
                    new.iter()
                        .map(|l| l.resource_label.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            } else if new.is_empty() && c.linked.iter().all(|l| l.timing == CostTiming::InBaseline)
            {
                s.push_str(&format!(
                    "; the waste existed before, but the line billed {} more than the baseline held",
                    fmt_usd(c.explained.round()).trim_end_matches(".00")
                ));
                s.push_str(&more(1));
            } else {
                s.push_str(&more(1));
            }
            s
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{CostDriver, FindingBuilder, ResourceKind, ResourceRef};
    use crate::model::CostLine;

    fn period(start: (i32, u32), end: (i32, u32), lines: &[(&str, &str, f64)]) -> CostPeriod {
        CostPeriod {
            start: NaiveDate::from_ymd_opt(start.0, start.1, 1).unwrap(),
            end: NaiveDate::from_ymd_opt(end.0, end.1, 1).unwrap(),
            estimated: false,
            lines: lines
                .iter()
                .map(|(s, u, a)| CostLine {
                    service: s.to_string(),
                    usage_type: u.to_string(),
                    amount: *a,
                })
                .collect(),
        }
    }

    fn nat_finding(region: &str) -> Finding {
        FindingBuilder::new(
            "nat-gateway-missing-gateway-endpoint",
            ResourceRef {
                kind: ResourceKind::NatGateway,
                id: "nat-0abc".into(),
                account_id: "123456789012".into(),
                region: region.into(),
                name: None,
                created: None,
            },
            "NAT gateway nat-0abc processes S3 traffic; no S3 gateway endpoint in vpc-123",
        )
        .cost(1500.0, 700.0)
        .driver(CostDriver::new(UsageFamily::NatGatewayBytes))
        .build()
    }

    fn report() -> CostReport {
        CostReport {
            currency: "USD".into(),
            periods: vec![
                period(
                    (2026, 10),
                    (2026, 11),
                    &[
                        ("EC2 - Other", "EUW1-NatGateway-Bytes", 300.0),
                        (
                            "Amazon Elastic Compute Cloud - Compute",
                            "EUW1-BoxUsage:c6i.2xlarge",
                            1000.0,
                        ),
                    ],
                ),
                period(
                    (2026, 11),
                    (2026, 12),
                    &[
                        ("EC2 - Other", "EUW1-NatGateway-Bytes", 1540.0),
                        (
                            "Amazon Elastic Compute Cloud - Compute",
                            "EUW1-BoxUsage:c6i.2xlarge",
                            1200.0,
                        ),
                    ],
                ),
            ],
        }
    }

    fn coverage() -> Coverage {
        crate::detectors::DetectorRegistry::builtin().coverage(&[])
    }

    fn at(y: i32, m: u32, d: u32) -> Option<DateTime<Utc>> {
        use chrono::TimeZone;
        Some(Utc.with_ymd_and_hms(y, m, d, 0, 0, 0).unwrap())
    }

    /// A finding billing `amount`/mo on `family`, whose cost started at `since`.
    fn waste(id: &str, family: UsageFamily, amount: f64, since: Option<DateTime<Utc>>) -> Finding {
        let mut f = nat_finding("eu-west-1");
        f.id = format!("test/{id}");
        f.resource.id = id.into();
        f.title = format!("waste {id}");
        f.monthly_savings = amount;
        f.cost_drivers = vec![CostDriver::new(family)];
        f.cost_since = since;
        f
    }

    fn line_report(usage_type: &str, service: &str, before: f64, after: f64) -> CostReport {
        CostReport {
            currency: "USD".into(),
            periods: vec![
                period((2026, 10), (2026, 11), &[(service, usage_type, before)]),
                period((2026, 11), (2026, 12), &[(service, usage_type, after)]),
            ],
        }
    }

    #[test]
    fn ranks_and_links_top_driver() {
        let s = explain(&report(), &[nat_finding("eu-west-1")], &coverage(), 5).unwrap();
        assert_eq!(s.delta, 1440.0);
        assert!(!s.normalized);
        let top = &s.drivers[0];
        assert_eq!(top.usage_type, "EUW1-NatGateway-Bytes");
        assert_eq!(top.delta, 1240.0);
        assert_eq!(top.linked_findings[0].resource_id, "nat-0abc");
        assert!(
            top.attributed,
            "usage-billed family: an old NAT can still explain a bytes spike"
        );
        // Start unknown: the waste's share of the line is assumed constant, so only the
        // growth of that share is credited: 700 - 700 * 300/1540.
        assert_eq!(top.attribution, Attribution::Partial);
        assert!(
            (top.explained_amount - 563.64).abs() < 0.01,
            "{}",
            top.explained_amount
        );
        assert!(
            top.explanation
                .starts_with("+$1,240 EUW1-NatGateway-Bytes in eu-west-1 -> NAT gateway nat-0abc"),
            "{}",
            top.explanation
        );
        let second = &s.drivers[1];
        assert!(second.linked_findings.is_empty());
        assert_eq!(second.attribution, Attribution::NoWasteFound);
        assert!(
            second
                .explanation
                .contains("not explained: ec2-rightsizing, old-generation-instance, idle-eks-cluster found no waste")
        );
        assert!(!second.explanation.contains("likely"));
    }

    #[test]
    fn region_mismatch_does_not_link() {
        let s = explain(&report(), &[nat_finding("us-east-1")], &coverage(), 5).unwrap();
        assert!(s.drivers[0].linked_findings.is_empty());
    }

    #[test]
    fn partial_month_is_normalized() {
        let mut r = report();
        r.periods[1].end = NaiveDate::from_ymd_opt(2026, 11, 16).unwrap();
        let s = explain(&r, &[], &coverage(), 5).unwrap();
        assert!(s.normalized);
        // 15-day partial month scaled x2.
        assert_eq!(s.current.total, (1540.0 + 1200.0) * 2.0);
    }

    #[test]
    fn waste_fully_in_baseline_does_not_explain_the_increase() {
        let r = line_report("EUW1-EBS:SnapshotUsage", "EC2 - Other", 100.0, 140.0);
        let old = waste("snap-old", UsageFamily::EbsSnapshot, 90.0, at(2026, 3, 1));
        let s = explain(&r, &[old], &coverage(), 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.linked_findings.len(), 1);
        assert_eq!(d.linked_findings[0].timing, CostTiming::InBaseline);
        assert_eq!(d.attribution, Attribution::Predates);
        assert!(!d.attributed);
        assert_eq!(d.explained_amount, 0.0);
        assert!(
            d.explanation
                .contains("already fully billed in the baseline")
        );
        assert!(d.hint.as_deref().unwrap().starts_with("EBS snapshots"));
    }

    #[test]
    fn resource_creation_is_the_default_start_for_existence_billed_waste() {
        let r = line_report("EUW1-EBS:SnapshotUsage", "EC2 - Other", 100.0, 140.0);
        let mut old = waste("snap-old", UsageFamily::EbsSnapshot, 90.0, None);
        old.resource.created = at(2026, 3, 1);
        let s = explain(&r, &[old], &coverage(), 5).unwrap();
        assert_eq!(s.drivers[0].attribution, Attribution::Predates);
    }

    #[test]
    fn newly_appeared_waste_explains_the_increase() {
        let r = line_report("EUW1-EBS:SnapshotUsage", "EC2 - Other", 100.0, 140.0);
        let old = waste("snap-old", UsageFamily::EbsSnapshot, 90.0, at(2026, 3, 1));
        let new = waste("snap-new", UsageFamily::EbsSnapshot, 40.0, at(2026, 11, 1));
        let s = explain(&r, &[old, new], &coverage(), 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.attribution, Attribution::Explained);
        assert!(d.attributed);
        assert_eq!(d.explained_amount, 40.0);
        assert_eq!(
            d.linked_findings[0].resource_id, "snap-new",
            "new waste ranks first"
        );
        assert_eq!(d.linked_findings[0].timing, CostTiming::New);
        assert!(
            d.explanation.contains("new in this window: snap-new"),
            "{}",
            d.explanation
        );
        assert!(d.hint.is_none());
    }

    #[test]
    fn waste_that_grew_partially_explains_with_the_amount() {
        let r = line_report("EUW1-EBS:SnapshotUsage", "EC2 - Other", 300.0, 1000.0);
        let old = waste("snap-old", UsageFamily::EbsSnapshot, 300.0, at(2026, 3, 1));
        let new = waste("snap-new", UsageFamily::EbsSnapshot, 200.0, at(2026, 11, 1));
        let s = explain(&r, &[old, new], &coverage(), 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.attribution, Attribution::Partial);
        assert!(d.attributed);
        assert_eq!(d.explained_amount, 200.0);
        assert!(
            d.explanation
                .contains("waste grew and explains ~$200 of the +$700"),
            "{}",
            d.explanation
        );
    }

    #[test]
    fn waste_that_started_mid_baseline_is_partly_in_the_baseline() {
        // Started 2026-10-21: 11 of 31 baseline days billed.
        let r = line_report("EUW1-EBS:SnapshotUsage", "EC2 - Other", 31.0, 90.0);
        let w = waste("snap", UsageFamily::EbsSnapshot, 90.0, at(2026, 10, 21));
        let s = explain(&r, &[w], &coverage(), 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.linked_findings[0].timing, CostTiming::StartedInBaseline);
        assert!((d.explained_amount - (90.0 - 90.0 * 11.0 / 31.0)).abs() < 0.01);
        assert_eq!(d.attribution, Attribution::Explained);
    }

    #[test]
    fn line_growth_beats_old_start_dates() {
        // Three clusters "in extended support since 2024" at $365/mo each, but the line billed
        // only $804 in the baseline: the waste cannot all have been there. More clusters (or
        // hours) entered extended support; that growth explains the increase.
        let svc = "Amazon Elastic Kubernetes Service";
        let r = line_report("EUW1-AmazonEKS-Hours:extendedSupport", svc, 804.0, 1080.0);
        let findings: Vec<Finding> = ["a", "b", "c"]
            .iter()
            .map(|id| waste(id, UsageFamily::EksExtendedSupport, 365.0, at(2024, 7, 1)))
            .collect();
        let s = explain(&r, &findings, &coverage(), 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.attribution, Attribution::Explained, "{}", d.explanation);
        assert_eq!(d.explained_amount, 276.0);
        assert!(!d.explanation.contains("does not explain"));
    }

    #[test]
    fn uncovered_usage_type_is_unexplained_not_organic() {
        let r = line_report(
            "EUW1-KMS-Requests",
            "AWS Key Management Service",
            150.0,
            1326.0,
        );
        let mut c = Coverage::default();
        c.add(UsageFamily::Ec2Instance, "ec2-rightsizing");
        let s = explain(&r, &[], &c, 5).unwrap();
        let d = &s.drivers[0];
        assert_eq!(d.attribution, Attribution::NoDetector);
        assert!(!d.explanation.contains("organic"));
        assert!(
            d.explanation
                .contains("unexplained: no detector covers EUW1-KMS-Requests"),
            "{}",
            d.explanation
        );
        assert!(d.hint.as_deref().unwrap().contains("Bucket Key"));

        // The built-in registry has a KMS detector: "looked and found nothing".
        let s = explain(&r, &[], &coverage(), 5).unwrap();
        assert_eq!(s.drivers[0].attribution, Attribution::NoWasteFound);
        assert!(
            s.drivers[0]
                .explanation
                .contains("s3-sse-kms-without-bucket-key")
        );

        // Families no detector can cover are always unexplained.
        let r = line_report("EUW1-ConfigurationItemRecorded", "AWS Config", 10.0, 90.0);
        let d = &explain(&r, &[], &coverage(), 5).unwrap().drivers[0];
        assert_eq!(d.attribution, Attribution::NoDetector);
        assert!(
            d.hint
                .as_deref()
                .unwrap()
                .starts_with("AWS Config recording")
        );
    }

    #[test]
    fn driver_amount_is_used_for_multi_line_findings() {
        // An idle cluster: $73 control plane + $500 nodes. Only $73 bills on the EKS line.
        let svc = "Amazon Elastic Kubernetes Service";
        let r = line_report("EUW1-AmazonEKS-Hours:perCluster", svc, 0.0, 73.0);
        let mut f = waste("dev", UsageFamily::EksControlPlane, 573.0, at(2026, 11, 1));
        f.cost_drivers = vec![
            CostDriver::new(UsageFamily::EksControlPlane).amount(73.0),
            CostDriver::with_detail(UsageFamily::Ec2Instance, "m5.xlarge").amount(500.0),
        ];
        let d = &explain(&r, &[f], &coverage(), 5).unwrap().drivers[0];
        assert_eq!(d.linked_findings[0].monthly_amount, 73.0);
        assert_eq!(d.attribution, Attribution::Explained);
    }

    #[test]
    fn needs_two_periods() {
        let mut r = report();
        r.periods.pop();
        assert!(explain(&r, &[], &coverage(), 5).is_none());
    }
}
