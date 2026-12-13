//! S3 buckets encrypted with SSE-KMS but without an S3 Bucket Key.
//!
//! Without a Bucket Key, S3 calls KMS for every object: `GenerateDataKey` per PUT and
//! `Decrypt` per GET. A busy bucket of small objects turns into millions of billed KMS
//! requests per day ($0.03 per 10,000). A Bucket Key lets S3 reuse a bucket-level data key
//! for a while, which AWS documents as cutting those requests by up to 99%.
//!
//! Request volume, in order of preference:
//! 1. the bucket's own S3 request metrics (`GetRequests` + `PutRequests`, one KMS call each);
//! 2. the account's KMS `CallCount` (`AWS/Usage`) in the region: the step change if there is
//!    one, otherwise the whole volume, shared among the candidate buckets;
//! 3. the region's `KMS-Requests` line in Cost Explorer (an upper bound, low confidence);
//! 4. nothing: the finding is reported unquantified, with low confidence.

use chrono::{DateTime, Duration, Utc};

use super::stats::{mean, median};
use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::inventory::KMS_S3_OPERATIONS;
use crate::model::{Bucket, ChangeEvent, MetricKind, MetricSeries};
use crate::pricing::PriceKey;
use crate::usage::{UsageFamily, parse_usage_type};

/// Share of S3-originated KMS requests a Bucket Key removes (AWS documents "up to 99%").
const BUCKET_KEY_REDUCTION: f64 = 0.95;
/// Recent/baseline ratio that counts as a step change in KMS call volume.
const STEP_RATIO: f64 = 3.0;
/// Days averaged for the "recent" request rate.
const RECENT_DAYS: usize = 7;
/// A configuration change this close to the KMS step is taken as its cause.
const CHANGE_MATCH_DAYS: i64 = 3;

#[derive(Debug, Default, Clone, Copy)]
pub struct S3SseKmsWithoutBucketKey;

/// Daily KMS call volume in a region: recent rate and, when present, a step change.
#[derive(Debug, Clone, Copy)]
struct KmsVolume {
    recent_per_day: f64,
    /// `(baseline per day, first day above 2x baseline)`.
    step: Option<(f64, DateTime<Utc>)>,
}

fn recent_mean(series: &MetricSeries) -> Option<f64> {
    let v = series.values();
    mean(&v[v.len().saturating_sub(RECENT_DAYS)..])
}

fn kms_volume(ctx: &DetectContext<'_>, account: &str, region: &str) -> Option<KmsVolume> {
    let series: Vec<&MetricSeries> = KMS_S3_OPERATIONS
        .iter()
        .filter_map(|op| ctx.metric(account, region, MetricKind::KmsCallCount, op))
        .filter(|s| !s.points.is_empty())
        .collect();
    if series.is_empty() {
        return None;
    }
    // Sum the operations per timestamp.
    let mut total: std::collections::BTreeMap<DateTime<Utc>, f64> = Default::default();
    for s in &series {
        for (t, v) in &s.points {
            *total.entry(*t).or_default() += v;
        }
    }
    let points: Vec<(DateTime<Utc>, f64)> = total.into_iter().collect();
    let values: Vec<f64> = points.iter().map(|(_, v)| *v).collect();
    let recent_per_day = mean(&values[values.len().saturating_sub(RECENT_DAYS)..])?;
    let step = (values.len() >= 2 * RECENT_DAYS)
        .then(|| median(&values[..values.len() / 3]))
        .flatten()
        .map(|b| b.max(1.0))
        .filter(|b| recent_per_day / b >= STEP_RATIO)
        .and_then(|b| {
            points
                .iter()
                .find(|(_, v)| *v > 2.0 * b)
                .map(|(t, _)| (b, *t))
        });
    Some(KmsVolume {
        recent_per_day,
        step,
    })
}

/// The latest encryption-config change on the bucket (CloudTrail `PutBucketEncryption`).
fn encryption_change<'a>(ctx: &DetectContext<'a>, b: &Bucket) -> Option<&'a ChangeEvent> {
    ctx.inventory
        .change_events
        .iter()
        .filter(|e| e.event_name == "PutBucketEncryption" && e.touches(&b.name))
        .max_by_key(|e| e.event_time)
}

/// `(before, after)` of the region's `KMS-Requests` lines in the last two CE periods, as
/// 30-day amounts.
fn ce_kms_requests(ctx: &DetectContext<'_>, region: &str) -> Option<(f64, f64)> {
    let costs = ctx.inventory.costs.as_ref()?;
    let n = costs.periods.len();
    let amount = |i: usize| {
        let p = &costs.periods[i];
        let sum: f64 = p
            .lines
            .iter()
            .filter(|l| {
                let u = parse_usage_type(&l.service, &l.usage_type);
                u.family == UsageFamily::KmsRequests && u.region.as_deref() == Some(region)
            })
            .map(|l| l.amount)
            .sum();
        sum * 30.0 / p.days() as f64
    };
    match n {
        0 => None,
        1 => Some((0.0, amount(0))),
        _ => Some((amount(n - 2), amount(n - 1))),
    }
    .filter(|(_, after)| *after > 0.0)
}

struct Estimate {
    calls_per_month: Option<f64>,
    confidence: Confidence,
    evidence: Vec<String>,
    since: Option<DateTime<Utc>>,
}

impl Detector for S3SseKmsWithoutBucketKey {
    fn id(&self) -> &'static str {
        "s3-sse-kms-without-bucket-key"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::KmsRequests]
    }

    fn summary(&self) -> &'static str {
        "S3 buckets using SSE-KMS without an S3 Bucket Key (one KMS request per object read/write)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let candidates: Vec<&Bucket> = ctx
            .inventory
            .buckets
            .iter()
            .filter(|b| {
                b.encryption
                    .as_ref()
                    .is_some_and(|e| e.is_sse_kms() && e.bucket_key_enabled != Some(true))
            })
            .collect();
        candidates
            .iter()
            .map(|b| self.finding(ctx, b, &candidates))
            .collect()
    }
}

impl S3SseKmsWithoutBucketKey {
    fn estimate(&self, ctx: &DetectContext<'_>, b: &Bucket, candidates: &[&Bucket]) -> Estimate {
        let peers: Vec<&&Bucket> = candidates
            .iter()
            .filter(|c| c.account_id == b.account_id && c.region == b.region)
            .collect();
        let change = encryption_change(ctx, b);
        let mut evidence = Vec::new();
        if let Some(e) = change {
            evidence.push(format!(
                "CloudTrail: PutBucketEncryption{} on {}",
                e.username
                    .as_deref()
                    .map(|u| format!(" by {u}"))
                    .unwrap_or_default(),
                e.event_time.format("%Y-%m-%d %H:%M UTC")
            ));
        }
        let kms = kms_volume(ctx, &b.account_id, &b.region);
        if let Some(k) = kms {
            evidence.push(match k.step {
                Some((base, at)) => format!(
                    "AWS/Usage KMS CallCount ({}) ~{:.1}M/day, up from ~{:.2}M/day before {}",
                    KMS_S3_OPERATIONS.join("+"),
                    k.recent_per_day / 1e6,
                    base / 1e6,
                    at.format("%Y-%m-%d")
                ),
                None => format!(
                    "AWS/Usage KMS CallCount ({}) ~{:.2}M/day (no step change)",
                    KMS_S3_OPERATIONS.join("+"),
                    k.recent_per_day / 1e6
                ),
            });
        }

        // 1. The bucket's own request metrics.
        let req: Vec<f64> = [MetricKind::S3GetRequests, MetricKind::S3PutRequests]
            .iter()
            .filter_map(|k| ctx.metric(&b.account_id, &b.region, *k, &b.name))
            .filter_map(recent_mean)
            .collect();
        if !req.is_empty() {
            let per_day: f64 = req.iter().sum();
            let per_day = kms.map_or(per_day, |k| {
                per_day.min(k.recent_per_day.max(per_day * 0.5))
            });
            evidence.push(format!(
                "S3 request metrics: ~{:.1}M GET+PUT/day, each one a KMS call without a Bucket Key",
                per_day / 1e6
            ));
            let corroborated = kms.is_some_and(|k| k.recent_per_day >= 0.5 * per_day);
            let since = change
                .map(|e| e.event_time)
                .or_else(|| kms.and_then(|k| k.step.map(|(_, t)| t)));
            return Estimate {
                calls_per_month: Some(per_day * 30.0),
                confidence: if corroborated {
                    Confidence::High
                } else {
                    Confidence::Medium
                },
                evidence,
                since,
            };
        }

        // 2. Account-level KMS calls in the region.
        if let Some(k) = kms {
            if let Some((base, at)) = k.step {
                // Which candidate changed encryption around the step?
                let near = |c: &Bucket| {
                    encryption_change(ctx, c).is_some_and(|e| {
                        (e.event_time - at).abs() <= Duration::days(CHANGE_MATCH_DAYS)
                    })
                };
                let causes: Vec<&&&Bucket> = peers.iter().filter(|c| near(c)).collect();
                let (share, confidence, since) = if causes.len() == 1 {
                    if causes[0].name == b.name {
                        evidence.push(format!(
                            "The KMS step on {} matches this bucket's encryption change",
                            at.format("%Y-%m-%d")
                        ));
                        (1.0, Confidence::Medium, change.map(|e| e.event_time))
                    } else {
                        // Another bucket's change explains the step. What is left is the
                        // baseline of every KMS caller: no evidence about this bucket.
                        evidence.push(format!(
                            "The KMS step on {} matches {}'s encryption change, not this bucket's; this bucket's own request volume is unknown",
                            at.format("%Y-%m-%d"),
                            causes[0].name
                        ));
                        return Estimate {
                            calls_per_month: None,
                            confidence: Confidence::Low,
                            evidence,
                            since: change.map(|e| e.event_time),
                        };
                    }
                } else if peers.len() == 1 {
                    (1.0, Confidence::Medium, Some(at))
                } else {
                    evidence.push(format!(
                        "Step shared equally among {} SSE-KMS buckets without a Bucket Key in {} (no per-bucket data)",
                        peers.len(),
                        b.region
                    ));
                    (1.0 / peers.len() as f64, Confidence::Low, None)
                };
                return Estimate {
                    calls_per_month: Some((k.recent_per_day - base) * 30.0 * share),
                    confidence,
                    evidence,
                    since: since.or(Some(at)).filter(|_| share == 1.0),
                };
            }
            if peers.len() > 1 {
                evidence.push(format!(
                    "KMS volume shared equally among {} SSE-KMS buckets without a Bucket Key in {} (no per-bucket data)",
                    peers.len(),
                    b.region
                ));
            }
            return Estimate {
                calls_per_month: Some(k.recent_per_day * 30.0 / peers.len() as f64),
                confidence: Confidence::Low,
                evidence,
                since: change.map(|e| e.event_time),
            };
        }

        // 3. Cost Explorer: the region's KMS request spend is an upper bound.
        if let Some((before, after)) = ce_kms_requests(ctx, &b.region)
            && let Some(per_req) = ctx.pricing.price(&b.region, &PriceKey::KmsRequest)
        {
            evidence.push(format!(
                "Cost Explorer KMS-Requests in {}: {} -> {}/mo (all KMS callers; no per-bucket request data)",
                b.region,
                fmt_usd(before),
                fmt_usd(after)
            ));
            // If spend grew after this bucket's encryption change, the growth is the better
            // estimate; otherwise share the whole line.
            let amount = match change {
                Some(_) if after > before => after - before,
                _ => after / peers.len() as f64,
            };
            return Estimate {
                calls_per_month: Some(amount / per_req),
                confidence: Confidence::Low,
                evidence,
                since: change.map(|e| e.event_time),
            };
        }

        // 4. Nothing to size it with.
        evidence.push(
            "No S3 request metrics, KMS CallCount or Cost Explorer data: savings not quantified"
                .to_owned(),
        );
        Estimate {
            calls_per_month: None,
            confidence: Confidence::Low,
            evidence,
            since: change.map(|e| e.event_time),
        }
    }

    fn finding(&self, ctx: &DetectContext<'_>, b: &Bucket, candidates: &[&Bucket]) -> Finding {
        let enc = b.encryption.as_ref().expect("candidate has encryption");
        let est = self.estimate(ctx, b, candidates);
        let per_req = ctx
            .pricing
            .price(&b.region, &PriceKey::KmsRequest)
            .unwrap_or(0.03 / 10_000.0);
        let key_label = enc
            .kms_master_key_id
            .as_deref()
            .map(|k| k.rsplit('/').next().unwrap_or(k).to_owned())
            .unwrap_or_else(|| "aws/s3".to_owned());
        let title = match est.calls_per_month {
            Some(calls) => format!(
                "S3 bucket {} uses SSE-KMS without a Bucket Key: ~{:.0}M KMS requests/mo (~{}/mo)",
                b.name,
                calls / 1e6,
                fmt_usd(calls * per_req)
            ),
            None => format!(
                "S3 bucket {} uses SSE-KMS without a Bucket Key (KMS request cost not quantified)",
                b.name
            ),
        };
        let mut f = FindingBuilder::new(
            self.id(),
            ResourceRef {
                kind: ResourceKind::S3Bucket,
                id: b.name.clone(),
                account_id: b.account_id.clone(),
                region: b.region.clone(),
                name: None,
                created: b.creation_date,
            },
            title,
        )
        .explanation(
            "Without an S3 Bucket Key, S3 calls KMS for every object it encrypts (GenerateDataKey \
             per PUT) or decrypts (Decrypt per GET), and each call is billed. A Bucket Key lets S3 \
             reuse a bucket-level key, cutting those requests by up to 99%.",
        )
        .evidence(format!(
            "GetBucketEncryption: SSEAlgorithm {}, KMSMasterKeyID {key_label}, BucketKeyEnabled {}",
            enc.sse_algorithm,
            match enc.bucket_key_enabled {
                Some(v) => v.to_string(),
                None => "absent (disabled)".to_owned(),
            }
        ));
        for e in &est.evidence {
            f = f.evidence(e.clone());
        }
        let (cost, savings) = est
            .calls_per_month
            .map(|c| (c * per_req, c * per_req * BUCKET_KEY_REDUCTION))
            .unwrap_or((0.0, 0.0));
        f = f
            .cost(cost, savings)
            .confidence(est.confidence)
            .risk(Risk::Medium)
            .remediation(
                "Enable the S3 Bucket Key on the bucket's default encryption (same KMS key)",
                vec![Action::EnableBucketKey {
                    bucket: b.name.clone(),
                    kms_master_key_id: enc.kms_master_key_id.clone(),
                }],
            )
            .note("Only objects written after the change use the Bucket Key: re-copy hot objects in place (S3 Batch Operations Copy) to convert existing ones.")
            .note("With a Bucket Key the KMS encryption context is the bucket ARN, not the object ARN: update key policies or IAM conditions on kms:EncryptionContext:aws:s3:arn first.")
            .note(format!(
                "Savings assume a Bucket Key removes {:.0}% of the bucket's KMS requests (AWS documents up to 99%).",
                BUCKET_KEY_REDUCTION * 100.0
            ))
            .driver(CostDriver::new(UsageFamily::KmsRequests))
            .cost_since(est.since);
        if est.calls_per_month.is_none() {
            f = f.unquantified();
        }
        f.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::{BucketEncryption, Inventory, LifecycleStatus, metric_query_id};
    use crate::pricing::PriceTable;

    fn bucket(name: &str, alg: &str, bucket_key: Option<bool>) -> Bucket {
        Bucket {
            account_id: ACCT.into(),
            region: REGION.into(),
            name: name.into(),
            creation_date: days_ago(400),
            lifecycle: LifecycleStatus::Configured(1),
            encryption: Some(BucketEncryption {
                sse_algorithm: alg.into(),
                kms_master_key_id: Some(format!(
                    "arn:aws:kms:eu-west-1:{ACCT}:key/1111-2222-{name}"
                )),
                bucket_key_enabled: bucket_key,
            }),
        }
    }

    fn run(inv: &Inventory) -> Vec<Finding> {
        let p = PriceTable::embedded();
        let t = Thresholds::default();
        S3SseKmsWithoutBucketKey.detect(&DetectContext {
            inventory: inv,
            pricing: &p,
            thresholds: &t,
            now: now(),
        })
    }

    fn kms_series(inv: &mut Inventory, op: &str, values: &[f64]) {
        inv.metrics.insert(
            ACCT,
            REGION,
            daily(&metric_query_id(MetricKind::KmsCallCount, op), values),
        );
    }

    #[test]
    fn only_sse_kms_without_bucket_key_is_flagged() {
        let mut inv = Inventory::empty(now());
        inv.buckets = vec![
            bucket("raw", "aws:kms", Some(false)),
            bucket("absent", "aws:kms", None),
            bucket("curated", "aws:kms", Some(true)),
            bucket("assets", "AES256", Some(false)),
            bucket("dsse", "aws:kms:dsse", None),
        ];
        let ids: Vec<String> = run(&inv).into_iter().map(|f| f.resource.id).collect();
        assert_eq!(ids, vec!["raw", "absent"]);
    }

    #[test]
    fn request_metrics_size_the_saving() {
        let mut inv = Inventory::empty(now());
        inv.buckets = vec![bucket("raw", "aws:kms", Some(false))];
        inv.metrics.insert(
            ACCT,
            REGION,
            daily(
                &metric_query_id(MetricKind::S3GetRequests, "raw"),
                &[10e6; 14],
            ),
        );
        kms_series(&mut inv, "Decrypt", &[10.2e6; 14]);
        let f = &run(&inv)[0];
        // 10M/day * 30 * $0.03/10k = $900/mo, 95% saved.
        assert!((f.monthly_cost - 900.0).abs() < 0.01, "{}", f.monthly_cost);
        assert!((f.monthly_savings - 855.0).abs() < 0.01);
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.cost_drivers[0].family, UsageFamily::KmsRequests);
    }

    #[test]
    fn kms_step_is_attributed_to_the_bucket_that_changed() {
        use crate::model::ChangeEvent;
        let mut inv = Inventory::empty(now());
        inv.buckets = vec![
            bucket("raw", "aws:kms", Some(false)),
            bucket("other", "aws:kms", None),
        ];
        let mut values = vec![0.2e6; 20];
        values.extend([8.2e6; 10]);
        kms_series(&mut inv, "Decrypt", &values);
        let step_day = now() - Duration::days(10);
        inv.change_events = vec![ChangeEvent {
            event_time: step_day - Duration::hours(6),
            event_source: "s3.amazonaws.com".into(),
            event_name: "PutBucketEncryption".into(),
            resources: vec!["arn:aws:s3:::raw".into()],
            username: Some("terraform-ci".into()),
            request_parameters: None,
        }];
        let f = run(&inv);
        let raw = f.iter().find(|f| f.resource.id == "raw").unwrap();
        let other = f.iter().find(|f| f.resource.id == "other").unwrap();
        // Step of 8M/day -> 240M/mo -> $720/mo.
        assert!(
            (raw.monthly_cost - 720.0).abs() < 0.01,
            "{}",
            raw.monthly_cost
        );
        assert_eq!(raw.confidence, Confidence::Medium);
        assert_eq!(raw.cost_since, Some(step_day - Duration::hours(6)));
        assert!(other.unquantified, "the step belongs to another bucket");
        assert_eq!(other.monthly_cost, 0.0);
        assert_eq!(other.confidence, Confidence::Low);
    }

    #[test]
    fn no_data_is_unquantified_low_confidence() {
        let mut inv = Inventory::empty(now());
        inv.buckets = vec![bucket("raw", "aws:kms", None)];
        let f = &run(&inv)[0];
        assert!(f.unquantified);
        assert_eq!(f.monthly_savings, 0.0);
        assert_eq!(f.confidence, Confidence::Low);
        assert!(f.title.contains("not quantified"));
    }
}
