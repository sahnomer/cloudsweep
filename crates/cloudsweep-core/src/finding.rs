//! Findings: what a detector reports, and the typed remediation actions the plan renders.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::iac::IacOwner;
use crate::model::Tags;
use crate::usage::UsageFamily;

/// How sure we are that acting on the finding saves the stated amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// Blast radius of the remediation if the finding turns out to be wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Low,
    Medium,
    High,
}

macro_rules! display_lowercase {
    ($t:ty) => {
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let s = match self {
                    Self::Low => "low",
                    Self::Medium => "medium",
                    Self::High => "high",
                };
                f.write_str(s)
            }
        }
    };
}
display_lowercase!(Confidence);
display_lowercase!(Risk);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    EbsVolume,
    EbsSnapshot,
    ElasticIp,
    LoadBalancer,
    Ec2Instance,
    RdsInstance,
    NatGateway,
    EksCluster,
    LogGroup,
    S3Bucket,
}

impl ResourceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::EbsVolume => "EBS volume",
            Self::EbsSnapshot => "EBS snapshot",
            Self::ElasticIp => "Elastic IP",
            Self::LoadBalancer => "Load balancer",
            Self::Ec2Instance => "EC2 instance",
            Self::RdsInstance => "RDS instance",
            Self::NatGateway => "NAT gateway",
            Self::EksCluster => "EKS cluster",
            Self::LogGroup => "Log group",
            Self::S3Bucket => "S3 bucket",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceRef {
    pub kind: ResourceKind,
    pub id: String,
    pub account_id: String,
    pub region: String,
    pub name: Option<String>,
    pub created: Option<DateTime<Utc>>,
}

/// A billing dimension the resource contributes to; used to link bill-spike lines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostDriver {
    pub family: UsageFamily,
    /// Instance type, DB class or volume type, when it narrows the match.
    pub detail: Option<String>,
    /// Monthly amount of this finding's waste billed on this usage family. `None` means
    /// "the finding's whole `monthly_savings`" (single-driver findings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_amount: Option<f64>,
}

impl CostDriver {
    pub fn new(family: UsageFamily) -> Self {
        Self {
            family,
            detail: None,
            monthly_amount: None,
        }
    }

    pub fn with_detail(family: UsageFamily, detail: impl Into<String>) -> Self {
        Self {
            family,
            detail: Some(detail.into()),
            monthly_amount: None,
        }
    }

    /// Set the monthly amount billed on this family (multi-driver findings).
    pub fn amount(mut self, monthly: f64) -> Self {
        self.monthly_amount = Some(round_cents(monthly.max(0.0)));
        self
    }
}

/// A concrete, reviewable change. The plan renderer turns these into AWS CLI commands
/// with safeguards (snapshot/AMI before delete, dry-run by default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    DeleteVolume {
        volume_id: String,
        snapshot_first: bool,
    },
    ModifyVolume {
        volume_id: String,
        volume_type: String,
        iops: Option<u32>,
        throughput: Option<u32>,
    },
    DeleteSnapshot {
        snapshot_id: String,
    },
    ArchiveSnapshot {
        snapshot_id: String,
    },
    ReleaseAddress {
        allocation_id: String,
        public_ip: String,
    },
    DeleteLoadBalancer {
        arn: String,
    },
    StopInstance {
        instance_id: String,
        ami_backup: bool,
    },
    ChangeInstanceType {
        instance_id: String,
        current_type: String,
        target_type: String,
    },
    StopDbInstance {
        db_instance_id: String,
    },
    ModifyDbInstanceClass {
        db_instance_id: String,
        target_class: String,
    },
    CreateGatewayEndpoint {
        vpc_id: String,
        service_name: String,
        route_table_ids: Vec<String>,
    },
    DeleteEksCluster {
        cluster_name: String,
        nodegroups: Vec<String>,
    },
    PutLogRetention {
        log_group: String,
        retention_days: u32,
    },
    PutBucketLifecycle {
        bucket: String,
        transition_days: u32,
    },
    /// Re-apply the bucket's SSE-KMS default encryption with `BucketKeyEnabled: true`.
    EnableBucketKey {
        bucket: String,
        kms_master_key_id: Option<String>,
    },
    /// Something only a human can do (change a log level, fix a teardown job, ...).
    Manual {
        description: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Remediation {
    pub summary: String,
    pub actions: Vec<Action>,
    /// Caveats a reviewer must read before acting.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable id: `<detector>/<resource id>`.
    pub id: String,
    pub detector: String,
    pub title: String,
    pub resource: ResourceRef,
    /// Why this is waste, in one or two sentences.
    pub explanation: String,
    pub evidence: Vec<String>,
    /// What the resource costs per month today (approximate list price).
    pub monthly_cost: f64,
    /// Estimated monthly saving if the remediation is applied.
    pub monthly_savings: f64,
    pub confidence: Confidence,
    pub risk: Risk,
    pub remediation: Remediation,
    pub cost_drivers: Vec<CostDriver>,
    /// When the billed amount behind this finding started (version left standard support,
    /// encryption config changed, ingestion jumped, resource created). Lets the spike
    /// explainer tell waste that was already in the baseline period from waste that is new.
    /// `None` when unknown.
    #[serde(default)]
    pub cost_since: Option<DateTime<Utc>>,
    /// The waste is real but there was no data to price it (`monthly_savings` is 0).
    /// Reported regardless of `min_monthly_savings`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unquantified: bool,
    /// Set by the engine when tags show the resource is managed by IaC.
    pub iac: Option<IacOwner>,
    pub tags: Tags,
}

/// Builder-ish constructor to keep detectors readable.
#[derive(Debug)]
pub struct FindingBuilder {
    finding: Finding,
}

impl FindingBuilder {
    pub fn new(detector: &str, resource: ResourceRef, title: impl Into<String>) -> Self {
        Self {
            finding: Finding {
                id: format!("{detector}/{}", resource.id),
                detector: detector.to_owned(),
                title: title.into(),
                resource,
                explanation: String::new(),
                evidence: Vec::new(),
                monthly_cost: 0.0,
                monthly_savings: 0.0,
                confidence: Confidence::Medium,
                risk: Risk::Medium,
                remediation: Remediation {
                    summary: String::new(),
                    actions: Vec::new(),
                    notes: Vec::new(),
                },
                cost_drivers: Vec::new(),
                cost_since: None,
                unquantified: false,
                iac: None,
                tags: Tags::new(),
            },
        }
    }

    pub fn explanation(mut self, s: impl Into<String>) -> Self {
        self.finding.explanation = s.into();
        self
    }

    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.finding.evidence.push(e.into());
        self
    }

    pub fn cost(mut self, monthly_cost: f64, monthly_savings: f64) -> Self {
        self.finding.monthly_cost = round_cents(monthly_cost);
        self.finding.monthly_savings = round_cents(monthly_savings.max(0.0));
        self
    }

    pub fn confidence(mut self, c: Confidence) -> Self {
        self.finding.confidence = c;
        self
    }

    pub fn risk(mut self, r: Risk) -> Self {
        self.finding.risk = r;
        self
    }

    pub fn remediation(mut self, summary: impl Into<String>, actions: Vec<Action>) -> Self {
        self.finding.remediation.summary = summary.into();
        self.finding.remediation.actions = actions;
        self
    }

    pub fn note(mut self, n: impl Into<String>) -> Self {
        self.finding.remediation.notes.push(n.into());
        self
    }

    pub fn driver(mut self, d: CostDriver) -> Self {
        self.finding.cost_drivers.push(d);
        self
    }

    /// When the cost behind the finding started (see [`Finding::cost_since`]).
    pub fn cost_since(mut self, t: Option<DateTime<Utc>>) -> Self {
        self.finding.cost_since = t;
        self
    }

    /// Mark the savings as not quantified (see [`Finding::unquantified`]).
    pub fn unquantified(mut self) -> Self {
        self.finding.unquantified = true;
        self
    }

    pub fn tags(mut self, tags: &Tags) -> Self {
        self.finding.tags = tags.clone();
        self
    }

    pub fn build(self) -> Finding {
        self.finding
    }
}

impl Finding {
    /// Monthly waste this finding bills on `driver`'s usage family.
    pub fn amount_on(&self, driver: &CostDriver) -> f64 {
        driver.monthly_amount.unwrap_or(self.monthly_savings)
    }
}

pub fn round_cents(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// `$1,234.56` style formatting.
pub fn fmt_usd(v: f64) -> String {
    let neg = v < 0.0;
    let cents = (v.abs() * 100.0).round() as u64;
    let (dollars, cents) = (cents / 100, cents % 100);
    let digits = dollars.to_string();
    let mut grouped = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    format!("{}${grouped}.{cents:02}", if neg { "-" } else { "" })
}

/// Signed `+$1,240` / `-$80` formatting for deltas (whole dollars).
pub fn fmt_delta(v: f64) -> String {
    let s = fmt_usd(v.abs().round());
    let s = s.trim_end_matches(".00");
    if v < 0.0 {
        format!("-{s}")
    } else {
        format!("+{s}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_money() {
        assert_eq!(fmt_usd(1234.5), "$1,234.50");
        assert_eq!(fmt_usd(0.0), "$0.00");
        assert_eq!(fmt_usd(-12.345), "-$12.35");
        assert_eq!(fmt_usd(1_000_000.0), "$1,000,000.00");
        assert_eq!(fmt_delta(1240.4), "+$1,240");
        assert_eq!(fmt_delta(-80.0), "-$80");
    }
}
