//! End-to-end tests of the `cloudsweep` binary against scenario fixtures (no AWS access).

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(variant: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../scenarios/cost/monthly-bill-spike/fixtures")
        .join(variant)
        .join("aws.json")
}

fn cloudsweep(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cloudsweep"))
        .args(args)
        // Make sure a stray ./cloudsweep.toml or credentials never influence tests.
        .env_remove("CLOUDSWEEP_CONFIG")
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cloudsweep")
}

fn stdout(o: &Output) -> String {
    assert!(
        o.status.success(),
        "cloudsweep failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn scan_json_report() {
    let f = fixture("nat-gateway-s3-traffic");
    let out = stdout(&cloudsweep(&[
        "scan",
        "--fixture",
        f.to_str().unwrap(),
        "--format",
        "json",
    ]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        v["findings"][0]["detector"],
        "nat-gateway-missing-gateway-endpoint"
    );
    assert_eq!(
        v["spike"]["drivers"][0]["usage_type"],
        "EUW1-NatGateway-Bytes"
    );
    assert_eq!(v["pricing"]["approximate"], true);
}

#[test]
fn scan_csv_and_markdown() {
    let f = fixture("cloudwatch-logs-ingestion");
    let csv = stdout(&cloudsweep(&[
        "scan",
        "--fixture",
        f.to_str().unwrap(),
        "-f",
        "csv",
    ]));
    let mut lines = csv.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("rank,finding_id,detector")
    );
    assert!(lines.next().unwrap().contains("log-ingestion-spike"));

    let md = stdout(&cloudsweep(&[
        "scan",
        "--fixture",
        f.to_str().unwrap(),
        "-f",
        "markdown",
    ]));
    assert!(md.contains("## Bill spike"));
    assert!(md.contains("EUW1-DataProcessing-Bytes"));
}

#[test]
fn spike_subcommand() {
    let f = fixture("forgotten-dev-eks-cluster");
    let out = stdout(&cloudsweep(&[
        "spike",
        "--fixture",
        f.to_str().unwrap(),
        "--top",
        "3",
    ]));
    assert!(out.contains("EUW1-BoxUsage:m5.xlarge"));
    assert!(out.contains("idle-eks-cluster: dev-sandbox"));
}

#[test]
fn fail_above_sets_exit_code() {
    let f = fixture("orphaned-ebs-and-snapshots");
    let o = cloudsweep(&[
        "scan",
        "--fixture",
        f.to_str().unwrap(),
        "--fail-above",
        "100",
    ]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn plan_from_saved_report() {
    let dir = std::env::temp_dir().join(format!("cloudsweep-cli-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let report = dir.join("report.json");
    let f = fixture("orphaned-ebs-and-snapshots");
    let o = cloudsweep(&[
        "scan",
        "--fixture",
        f.to_str().unwrap(),
        "-f",
        "json",
        "-o",
        report.to_str().unwrap(),
    ]);
    assert!(o.status.success());
    let o = cloudsweep(&[
        "plan",
        "--report",
        report.to_str().unwrap(),
        "--out-dir",
        dir.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let script = std::fs::read_to_string(dir.join("remediation.sh")).unwrap();
    assert!(script.contains("safe_delete_volume eu-west-1 vol-0c100000000a11ce0"));
    assert!(script.contains(
        "run aws ec2 delete-snapshot --region eu-west-1 --snapshot-id snap-0e4c1105a5e0b0000"
    ));
    assert!(dir.join("remediation-iac.md").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn config_ignores_detectors() {
    let dir = std::env::temp_dir().join(format!("cloudsweep-cfg-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cloudsweep.toml");
    std::fs::write(&cfg, "[ignore]\ndetectors = [\"unattached-ebs-volume\"]\n").unwrap();
    let f = fixture("orphaned-ebs-and-snapshots");
    let out = stdout(&cloudsweep(&[
        "scan",
        "--config",
        cfg.to_str().unwrap(),
        "--fixture",
        f.to_str().unwrap(),
        "-f",
        "json",
    ]));
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["detector"] != "unattached-ebs-volume")
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn detectors_lists_builtins() {
    let out = stdout(&cloudsweep(&["detectors"]));
    assert_eq!(out.lines().count(), 15);
    assert!(out.contains("s3-sse-kms-without-bucket-key"));
    assert!(out.contains("nat-gateway-missing-gateway-endpoint"));
}
