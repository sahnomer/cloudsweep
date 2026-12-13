//! Scenario-catalog regression tests.
//!
//! Runs the full pipeline (fixture inventory -> collect -> detectors -> spike explainer ->
//! plan) on every variant of the cost scenarios cloudsweep owns and checks the result against
//! the variant's `expected.json` (`cloudsweep` block).

use std::path::{Path, PathBuf};

use cloudsweep_core::inventory::fixture::FixtureInventory;
use cloudsweep_core::{CollectOptions, Config, PriceTable, ScanReport, Scanner, collect, plan};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Expected {
    scenario: String,
    variant: String,
    root_cause_category: String,
    affected_resources: Vec<String>,
    cloudsweep: CloudsweepExpectation,
}

#[derive(Debug, Deserialize)]
struct CloudsweepExpectation {
    top_spike_usage_type: String,
    /// `None`: the top driver must not be linked to any finding.
    #[serde(default)]
    top_spike_linked_detector: Option<String>,
    #[serde(default)]
    top_spike_linked_resource: Option<String>,
    /// Expected `Attribution` (snake_case), e.g. `explained`, `no_waste_found`.
    #[serde(default)]
    top_spike_attribution: Option<String>,
    #[serde(default)]
    top_spike_hint_contains: Option<String>,
    #[serde(default)]
    top_finding_detector: Option<String>,
    #[serde(default)]
    top_finding_resource: Option<String>,
    /// False when the top finding is real waste but not the scenario's root cause.
    #[serde(default = "yes")]
    top_finding_is_root_cause: bool,
    #[serde(default)]
    red_herring_usage_types: Vec<String>,
    #[serde(default)]
    suppressed_resources: Vec<String>,
    /// Resources that must not get any finding (decoys that look like the root cause).
    #[serde(default)]
    no_finding_resources: Vec<String>,
}

fn yes() -> bool {
    true
}

/// Scenarios cloudsweep owns (other tools' scenarios are not asserted here).
const SCENARIOS: &[&str] = &["monthly-bill-spike", "kms-and-support-charges"];

fn scenario_dir(id: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scenarios/cost")
        .join(id)
        .canonicalize()
        .expect("scenario directory exists")
}

fn variants() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = SCENARIOS
        .iter()
        .flat_map(|id| {
            std::fs::read_dir(scenario_dir(id).join("fixtures"))
                .expect("fixtures dir")
                .map(|e| e.unwrap().path())
        })
        .filter(|p| p.join("aws.json").exists())
        .collect();
    v.sort();
    v
}

async fn run(dir: &Path) -> (Expected, ScanReport) {
    let expected: Expected =
        serde_json::from_str(&std::fs::read_to_string(dir.join("expected.json")).unwrap())
            .unwrap_or_else(|e| panic!("{}: bad expected.json: {e}", dir.display()));
    let fx = FixtureInventory::from_path(&dir.join("aws.json")).unwrap();
    let now = fx.captured_at().expect("fixture has _meta.captured_at");
    let inventory = collect(&fx, &CollectOptions::new(now)).await;
    assert!(
        inventory.warnings.is_empty(),
        "{}: collection warnings {:?}",
        dir.display(),
        inventory.warnings
    );
    let report = Scanner::new(Config::default()).scan(&inventory, &PriceTable::embedded());
    (expected, report)
}

#[tokio::test]
async fn catalog_has_all_variants() {
    let names: Vec<String> = variants()
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for want in [
        "cloudwatch-logs-ingestion",
        "forgotten-dev-eks-cluster",
        "nat-gateway-s3-traffic",
        "orphaned-ebs-and-snapshots",
        "sse-kms-bucket-key-dropped",
        "eks-entered-extended-support",
        "kms-calls-from-application",
    ] {
        assert!(names.iter().any(|n| n == want), "missing variant {want}");
    }
}

#[tokio::test]
async fn every_variant_matches_expected() {
    for dir in variants() {
        let (exp, report) = run(&dir).await;
        let ctx = format!("{}/{}", exp.scenario, exp.variant);
        let c = &exp.cloudsweep;
        assert_eq!(
            dir.file_name().unwrap().to_string_lossy(),
            exp.variant,
            "{ctx}"
        );
        assert!(!exp.root_cause_category.is_empty());

        // 1. Top-ranked bill-spike driver and what it links to.
        let spike = report
            .spike
            .as_ref()
            .unwrap_or_else(|| panic!("{ctx}: no spike analysis"));
        let top = &spike.drivers[0];
        assert_eq!(
            top.usage_type, c.top_spike_usage_type,
            "{ctx}: top spike driver"
        );
        if let Some(a) = &c.top_spike_attribution {
            assert_eq!(
                &serde_json::to_value(top.attribution).unwrap(),
                a,
                "{ctx}: top driver attribution ({})",
                top.explanation
            );
        }
        if let Some(h) = &c.top_spike_hint_contains {
            assert!(
                top.hint.as_deref().is_some_and(|x| x.contains(h.as_str())),
                "{ctx}: hint {:?}",
                top.hint
            );
        }
        match &c.top_spike_linked_detector {
            Some(det) => {
                assert!(
                    top.attributed,
                    "{ctx}: top driver should be attributed to waste: {}",
                    top.explanation
                );
                let link = top
                    .linked_findings
                    .first()
                    .unwrap_or_else(|| panic!("{ctx}: top driver has no linked finding"));
                assert_eq!(&link.detector, det, "{ctx}: linked detector");
                if let Some(r) = &c.top_spike_linked_resource {
                    assert_eq!(&link.resource_id, r, "{ctx}: linked resource");
                }
            }
            None => {
                assert!(!top.attributed, "{ctx}: {}", top.explanation);
                assert!(
                    !top.explanation.contains("likely organic"),
                    "{ctx}: unknown must look unknown: {}",
                    top.explanation
                );
            }
        }

        // 2. Top finding by savings.
        if let Some(det) = &c.top_finding_detector {
            let first = &report.findings[0];
            assert_eq!(&first.detector, det, "{ctx}: top finding detector");
            if let Some(r) = &c.top_finding_resource {
                assert_eq!(&first.resource.id, r, "{ctx}: top finding resource");
            }
            if c.top_finding_is_root_cause {
                assert!(
                    exp.affected_resources
                        .iter()
                        .any(|a| a == &first.resource.id
                            || a.ends_with(&format!("/{}", first.resource.id))),
                    "{ctx}: top finding {} not among affected resources",
                    first.resource.id
                );
            }
        }
        for r in &c.no_finding_resources {
            assert!(
                report.findings.iter().all(|f| &f.resource.id != r),
                "{ctx}: decoy {r} got a finding"
            );
        }

        // 3. Red herrings must not be blamed.
        for rh in &c.red_herring_usage_types {
            for d in spike.drivers.iter().filter(|d| &d.usage_type == rh) {
                assert!(
                    !d.attributed,
                    "{ctx}: red herring {rh} was attributed to {:?}",
                    d.linked_findings.first().map(|l| &l.finding_id)
                );
            }
        }

        // 4. Ignore rules.
        for s in &c.suppressed_resources {
            assert!(
                report.suppressed.iter().any(|x| x.finding_id.ends_with(s)),
                "{ctx}: {s} should be suppressed"
            );
            assert!(
                report.findings.iter().all(|f| &f.resource.id != s),
                "{ctx}: {s} should not be reported"
            );
        }
    }
}

#[tokio::test]
async fn every_variant_produces_a_safe_plan() {
    for dir in variants() {
        let (exp, report) = run(&dir).await;
        let script = plan::remediation_script(&report);
        assert!(
            script.contains(r#"DRY_RUN="${DRY_RUN:-1}""#),
            "{}: dry-run default",
            exp.variant
        );
        assert!(!script.contains("--force"), "{}", exp.variant);
        // Volume deletes always go through the snapshot-first helper.
        assert!(
            !script
                .lines()
                .any(|l| l.trim_start().starts_with("run aws ec2 delete-volume")),
            "{}: raw delete-volume without snapshot",
            exp.variant
        );
        // The script must at least parse.
        if let Ok(out) = std::process::Command::new("bash")
            .arg("-n")
            .arg("-c")
            .arg(&script)
            .output()
        {
            assert!(
                out.status.success(),
                "{}: bash -n failed: {}",
                exp.variant,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let notes = plan::iac_notes(&report);
        assert!(notes.starts_with("# cloudsweep: IaC remediation notes"));
    }
}

#[tokio::test]
async fn nat_variant_explains_with_endpoint_remediation() {
    let dir = scenario_dir("monthly-bill-spike").join("fixtures/nat-gateway-s3-traffic");
    let (_, report) = run(&dir).await;
    let spike = report.spike.as_ref().unwrap();
    assert!(
        spike.drivers[0]
            .explanation
            .contains("no S3 gateway endpoint in vpc-0a1b2c3d4e5f67890"),
        "{}",
        spike.drivers[0].explanation
    );
    let script = plan::remediation_script(&report);
    assert!(script.contains(
        "run aws ec2 create-vpc-endpoint --region eu-west-1 --vpc-id vpc-0a1b2c3d4e5f67890 \
         --vpc-endpoint-type Gateway --service-name com.amazonaws.eu-west-1.s3 \
         --route-table-ids rtb-0a1b2c3d4e5f6a001 rtb-0a1b2c3d4e5f6a002"
    ));
}

#[tokio::test]
async fn logs_variant_is_normalized_partial_month() {
    let dir = scenario_dir("monthly-bill-spike").join("fixtures/cloudwatch-logs-ingestion");
    let (_, report) = run(&dir).await;
    let spike = report.spike.unwrap();
    assert!(
        spike.normalized,
        "partial November must be compared as a run rate"
    );
    assert!(spike.current.estimated);
}

#[tokio::test]
async fn bucket_key_variant_dates_the_change_and_plans_the_fix() {
    let dir = scenario_dir("kms-and-support-charges").join("fixtures/sse-kms-bucket-key-dropped");
    let (_, report) = run(&dir).await;
    let f = &report.findings[0];
    assert!(
        f.evidence
            .iter()
            .any(|e| e.contains("PutBucketEncryption") && e.contains("2026-10-14")),
        "{:?}",
        f.evidence
    );
    assert!(
        f.evidence
            .iter()
            .any(|e| e.contains("BucketKeyEnabled absent"))
    );
    assert_eq!(f.cost_since.unwrap().date_naive().to_string(), "2026-10-14");
    // The cold SSE-KMS archive is real (unpriced) hygiene, not the cause.
    let archive = report
        .findings
        .iter()
        .find(|f| f.resource.id == "example-audit-archive")
        .expect("archive reported");
    assert!(archive.unquantified);
    let script = plan::remediation_script(&report);
    assert!(script.contains(
        "run aws s3api put-bucket-encryption --bucket example-media-thumbs \
         --server-side-encryption-configuration file://sse-example-media-thumbs.json"
    ));
    assert!(script.contains(r#""BucketKeyEnabled": true"#));
}

#[tokio::test]
async fn extended_support_variant_separates_new_from_old_waste() {
    use cloudsweep_core::spike::CostTiming;
    let dir = scenario_dir("kms-and-support-charges").join("fixtures/eks-entered-extended-support");
    let (_, report) = run(&dir).await;
    let top = &report.spike.as_ref().unwrap().drivers[0];
    let timing = |id: &str| {
        top.linked_findings
            .iter()
            .find(|l| l.resource_id == id)
            .unwrap()
            .timing
    };
    assert_eq!(timing("payments-staging"), CostTiming::StartedInBaseline);
    assert_eq!(timing("ml-batch"), CostTiming::InBaseline);
    assert!(
        top.explanation
            .contains("new in this window: payments-staging")
    );
    assert!(
        top.explanation
            .contains("1 older finding(s) were already billed")
    );
}
