//! `cloudsweep plan`: a reviewable remediation script plus IaC notes.
//!
//! cloudsweep never changes anything itself. The plan is a bash script of AWS CLI commands
//! that is **dry-run by default**, asks before each step, checks it runs against the right
//! account, and takes a snapshot / AMI / final DB snapshot before anything destructive.
//! Resources owned by IaC get their commands commented out and a note on what to change in
//! code instead (`remediation-iac.md`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::engine::ScanReport;
use crate::finding::{Action, Finding, fmt_usd};
use crate::iac::{IacOwner, IacTool};

/// Quote a value for bash if needed.
pub fn sh_quote(s: &str) -> String {
    let safe = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:=,@+-".contains(c));
    if safe {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

const PRELUDE: &str = r#"set -euo pipefail

DRY_RUN="${DRY_RUN:-1}"        # 1 = print commands only (default), 0 = execute
ONLY="${ONLY:-}"               # comma-separated step numbers to run, e.g. ONLY=1,4
ASSUME_YES="${ASSUME_YES:-0}"  # 1 = do not prompt before each step
STAMP="$(date -u +%Y%m%d%H%M%S)"
BACKUP_DIR="cloudsweep-backup-${STAMP}"

log() { printf '%s\n' "$*" >&2; }

# run <cmd...>: print in dry-run mode, execute otherwise.
run() {
  if [[ "$DRY_RUN" != "0" ]]; then printf '[dry-run] %s\n' "$*"; return 0; fi
  log "+ $*"
  "$@"
}

# backup_json <file> <cmd...>: save describe-* output before changing anything.
backup_json() {
  local file="$1"; shift
  if [[ "$DRY_RUN" != "0" ]]; then printf '[dry-run] %s > %s/%s\n' "$*" "$BACKUP_DIR" "$file"; return 0; fi
  mkdir -p "$BACKUP_DIR"
  "$@" > "${BACKUP_DIR}/${file}"
  log "  saved ${BACKUP_DIR}/${file}"
}

check_account() {
  local want="$1" have
  have="$(aws sts get-caller-identity --query Account --output text)"
  if [[ "$have" != "$want" ]]; then
    log "  credentials are for account ${have}, this step targets ${want}: skipping"
    return 1
  fi
}

# step <n> <account> <title>: returns non-zero when the step should be skipped.
step() {
  if [[ -n "$ONLY" && ",${ONLY}," != *",$1,"* ]]; then return 1; fi
  printf '\n=== [%s] %s\n' "$1" "$3"
  if [[ "$DRY_RUN" == "0" ]]; then
    check_account "$2" || return 1
    if [[ "$ASSUME_YES" != "1" ]]; then
      local answer
      read -r -p "Apply step $1? [y/N] " answer
      [[ "$answer" == "y" || "$answer" == "Y" ]] || { log "  skipped"; return 1; }
    fi
  fi
}

# safe_delete_volume <region> <volume-id>: snapshot, wait, delete.
safe_delete_volume() {
  local region="$1" vol="$2" snap
  if [[ "$DRY_RUN" != "0" ]]; then
    printf '[dry-run] aws ec2 create-snapshot --region %s --volume-id %s (backup, tagged cloudsweep:backup-of)\n' "$region" "$vol"
    printf '[dry-run] aws ec2 wait snapshot-completed --region %s --snapshot-ids <new snapshot>\n' "$region"
    printf '[dry-run] aws ec2 delete-volume --region %s --volume-id %s\n' "$region" "$vol"
    return 0
  fi
  snap="$(aws ec2 create-snapshot --region "$region" --volume-id "$vol" \
    --description "cloudsweep backup of ${vol} before delete" \
    --tag-specifications "ResourceType=snapshot,Tags=[{Key=cloudsweep:backup-of,Value=${vol}}]" \
    --query SnapshotId --output text)"
  log "  backup snapshot ${snap}; waiting for it to complete"
  aws ec2 wait snapshot-completed --region "$region" --snapshot-ids "$snap"
  aws ec2 delete-volume --region "$region" --volume-id "$vol"
}

# safe_stop_instance <region> <instance-id>: AMI backup (no reboot), wait, stop.
safe_stop_instance() {
  local region="$1" id="$2" ami
  if [[ "$DRY_RUN" != "0" ]]; then
    printf '[dry-run] aws ec2 create-image --region %s --instance-id %s --no-reboot --name cloudsweep-%s-<stamp>\n' "$region" "$id" "$id"
    printf '[dry-run] aws ec2 wait image-available --region %s --image-ids <new ami>\n' "$region"
    printf '[dry-run] aws ec2 stop-instances --region %s --instance-ids %s\n' "$region" "$id"
    return 0
  fi
  ami="$(aws ec2 create-image --region "$region" --instance-id "$id" --no-reboot \
    --name "cloudsweep-${id}-${STAMP}" --query ImageId --output text)"
  log "  backup AMI ${ami}; waiting for it to become available"
  aws ec2 wait image-available --region "$region" --image-ids "$ami"
  aws ec2 stop-instances --region "$region" --instance-ids "$id"
}

# resize_instance <region> <instance-id> <type>: stop, modify, start (brief downtime).
resize_instance() {
  local region="$1" id="$2" type="$3"
  run aws ec2 stop-instances --region "$region" --instance-ids "$id"
  run aws ec2 wait instance-stopped --region "$region" --instance-ids "$id"
  run aws ec2 modify-instance-attribute --region "$region" --instance-id "$id" --instance-type "{\"Value\": \"${type}\"}"
  run aws ec2 start-instances --region "$region" --instance-ids "$id"
}
"#;

fn is_graviton(instance_type: &str) -> bool {
    crate::detectors::rightsizing::split_type(instance_type).is_some_and(|(family, _)| {
        family
            .trim_start_matches(|c: char| c.is_ascii_alphabetic())
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .contains('g')
    })
}

/// Shell lines for one action (without the `if step` wrapper).
fn action_lines(f: &Finding, action: &Action) -> Vec<String> {
    let r = sh_quote(&f.resource.region);
    let q = |s: &str| sh_quote(s);
    match action {
        Action::DeleteVolume {
            volume_id,
            snapshot_first: true,
        } => vec![format!("safe_delete_volume {r} {}", q(volume_id))],
        Action::DeleteVolume { volume_id, .. } => vec![format!(
            "run aws ec2 delete-volume --region {r} --volume-id {}",
            q(volume_id)
        )],
        Action::ModifyVolume {
            volume_id,
            volume_type,
            iops,
            throughput,
        } => {
            let mut cmd = format!(
                "run aws ec2 modify-volume --region {r} --volume-id {} --volume-type {}",
                q(volume_id),
                q(volume_type)
            );
            if let Some(i) = iops {
                let _ = write!(cmd, " --iops {i}");
            }
            if let Some(t) = throughput {
                let _ = write!(cmd, " --throughput {t}");
            }
            vec![cmd]
        }
        Action::DeleteSnapshot { snapshot_id } => vec![
            format!(
                "# keep but cheaper: run aws ec2 modify-snapshot-tier --region {r} --snapshot-id {} --storage-tier archive",
                q(snapshot_id)
            ),
            format!(
                "run aws ec2 delete-snapshot --region {r} --snapshot-id {}",
                q(snapshot_id)
            ),
        ],
        Action::ArchiveSnapshot { snapshot_id } => vec![format!(
            "run aws ec2 modify-snapshot-tier --region {r} --snapshot-id {} --storage-tier archive",
            q(snapshot_id)
        )],
        Action::ReleaseAddress {
            allocation_id,
            public_ip,
        } => vec![
            format!("# releasing {public_ip}: it cannot be guaranteed back"),
            format!(
                "run aws ec2 release-address --region {r} --allocation-id {}",
                q(allocation_id)
            ),
        ],
        Action::DeleteLoadBalancer { arn } => {
            let name = f.resource.name.clone().unwrap_or_else(|| "lb".to_owned());
            vec![
                format!(
                    "backup_json {} aws elbv2 describe-listeners --region {r} --load-balancer-arn {}",
                    q(&format!("elbv2-{name}-listeners.json")),
                    q(arn)
                ),
                format!(
                    "run aws elbv2 delete-load-balancer --region {r} --load-balancer-arn {}",
                    q(arn)
                ),
            ]
        }
        Action::StopInstance {
            instance_id,
            ami_backup: true,
        } => vec![format!("safe_stop_instance {r} {}", q(instance_id))],
        Action::StopInstance { instance_id, .. } => vec![format!(
            "run aws ec2 stop-instances --region {r} --instance-ids {}",
            q(instance_id)
        )],
        Action::ChangeInstanceType {
            instance_id,
            current_type,
            target_type,
        } if is_graviton(target_type) && !is_graviton(current_type) => vec![
            format!(
                "# {current_type} (x86_64) -> {target_type} (arm64) cannot be changed in place: build an arm64 AMI,"
            ),
            "# launch a replacement (launch template / ASG / Terraform) and cut traffic over."
                .to_owned(),
            format!(
                "# same-architecture fallback: resize_instance {r} {} <smaller x86 type>",
                q(instance_id)
            ),
        ],
        Action::ChangeInstanceType {
            instance_id,
            target_type,
            ..
        } => vec![format!(
            "resize_instance {r} {} {}",
            q(instance_id),
            q(target_type)
        )],
        Action::StopDbInstance { db_instance_id } => vec![format!(
            "run aws rds stop-db-instance --region {r} --db-instance-identifier {} --db-snapshot-identifier \"cloudsweep-{}-${{STAMP}}\"",
            q(db_instance_id),
            db_instance_id
        )],
        Action::ModifyDbInstanceClass {
            db_instance_id,
            target_class,
        } => vec![
            format!(
                "run aws rds create-db-snapshot --region {r} --db-instance-identifier {} --db-snapshot-identifier \"cloudsweep-{}-${{STAMP}}\"",
                q(db_instance_id),
                db_instance_id
            ),
            format!(
                "run aws rds modify-db-instance --region {r} --db-instance-identifier {} --db-instance-class {} --no-apply-immediately",
                q(db_instance_id),
                q(target_class)
            ),
        ],
        Action::CreateGatewayEndpoint {
            vpc_id,
            service_name,
            route_table_ids,
        } => {
            if route_table_ids.is_empty() {
                vec![
                    "# route tables unknown: fill in the private route tables that use the NAT"
                        .to_owned(),
                    format!(
                        "# run aws ec2 create-vpc-endpoint --region {r} --vpc-id {} --vpc-endpoint-type Gateway --service-name {} --route-table-ids <rtb-...>",
                        q(vpc_id),
                        q(service_name)
                    ),
                ]
            } else {
                vec![format!(
                    "run aws ec2 create-vpc-endpoint --region {r} --vpc-id {} --vpc-endpoint-type Gateway --service-name {} --route-table-ids {}",
                    q(vpc_id),
                    q(service_name),
                    route_table_ids
                        .iter()
                        .map(|s| q(s))
                        .collect::<Vec<_>>()
                        .join(" ")
                )]
            }
        }
        Action::DeleteEksCluster {
            cluster_name,
            nodegroups,
        } => {
            let c = q(cluster_name);
            let mut v = vec![format!(
                "backup_json {} aws eks describe-cluster --region {r} --name {c}",
                q(&format!("eks-{cluster_name}.json"))
            )];
            for ng in nodegroups {
                let n = q(ng);
                v.push(format!(
                    "run aws eks delete-nodegroup --region {r} --cluster-name {c} --nodegroup-name {n}"
                ));
                v.push(format!(
                    "run aws eks wait nodegroup-deleted --region {r} --cluster-name {c} --nodegroup-name {n}"
                ));
            }
            v.push(format!(
                "run aws eks delete-cluster --region {r} --name {c}"
            ));
            v
        }
        Action::PutLogRetention {
            log_group,
            retention_days,
        } => vec![format!(
            "run aws logs put-retention-policy --region {r} --log-group-name {} --retention-in-days {retention_days}",
            q(log_group)
        )],
        Action::PutBucketLifecycle {
            bucket,
            transition_days,
        } => {
            let file = format!("lifecycle-{bucket}.json");
            vec![
                format!("cat > {} <<'JSON'", q(&file)),
                format!(
                    r#"{{"Rules": [{{"ID": "cloudsweep-tiering", "Status": "Enabled", "Filter": {{}},
  "Transitions": [{{"Days": {transition_days}, "StorageClass": "INTELLIGENT_TIERING"}}],
  "AbortIncompleteMultipartUpload": {{"DaysAfterInitiation": 7}}}}]}}"#
                ),
                "JSON".to_owned(),
                "# put-bucket-lifecycle-configuration REPLACES any existing rules (none existed at scan time)".to_owned(),
                format!(
                    "run aws s3api put-bucket-lifecycle-configuration --bucket {} --lifecycle-configuration file://{}",
                    q(bucket),
                    q(&file)
                ),
            ]
        }
        Action::EnableBucketKey {
            bucket,
            kms_master_key_id,
        } => {
            let file = format!("sse-{bucket}.json");
            let key = kms_master_key_id
                .as_deref()
                .map(|k| format!(r#", "KMSMasterKeyID": "{k}""#))
                .unwrap_or_default();
            vec![
                format!("cat > {} <<'JSON'", q(&file)),
                format!(
                    r#"{{"Rules": [{{"ApplyServerSideEncryptionByDefault": {{"SSEAlgorithm": "aws:kms"{key}}}, "BucketKeyEnabled": true}}]}}"#
                ),
                "JSON".to_owned(),
                "# Same key, Bucket Key on. Only NEW objects use it; re-copy hot objects in place to convert them.".to_owned(),
                "# Key policies / IAM conditions on kms:EncryptionContext:aws:s3:arn must allow the BUCKET ARN.".to_owned(),
                format!(
                    "run aws s3api put-bucket-encryption --bucket {} --server-side-encryption-configuration file://{}",
                    q(bucket),
                    q(&file)
                ),
            ]
        }
        Action::Manual { description } => vec![format!("# MANUAL: {description}")],
    }
}

fn has_command(lines: &[String]) -> bool {
    lines.iter().any(|l| !l.starts_with('#'))
}

/// The remediation script (`remediation.sh`).
pub fn remediation_script(r: &ScanReport) -> String {
    let mut o = String::new();
    let rule = "# ".to_owned() + &"=".repeat(77);
    let _ = writeln!(o, "#!/usr/bin/env bash\n{rule}");
    let _ = writeln!(o, "# cloudsweep remediation plan");
    let _ = writeln!(
        o,
        "# generated {} by cloudsweep {} | account(s): {} | region(s): {}",
        r.generated_at.format("%Y-%m-%d %H:%M UTC"),
        r.version,
        r.accounts.join(", "),
        r.regions.join(", ")
    );
    let _ = writeln!(
        o,
        "# estimated savings if every step is applied: ~{}/mo ({} v{}, approximate)",
        fmt_usd(r.summary.total_monthly_savings),
        r.pricing.name,
        r.pricing.version
    );
    o.push_str(
        "#\n\
         # REVIEW EVERY STEP. Nothing changes unless you set DRY_RUN=0.\n\
         #   bash remediation.sh                       # dry run: print the commands\n\
         #   DRY_RUN=0 bash remediation.sh             # execute, confirming each step\n\
         #   ONLY=2,5 DRY_RUN=0 bash remediation.sh    # execute selected steps only\n\
         # Destructive steps snapshot / AMI / back up first. Steps for IaC-managed resources\n\
         # are commented out: change the code instead (see remediation-iac.md).\n",
    );
    let _ = writeln!(o, "{rule}\n");
    o.push_str(PRELUDE);

    let mut seen = BTreeSet::new();
    let mut step_no = 0;
    for f in &r.findings {
        let key = ScanReport::resource_key(f);
        if !seen.insert(key.clone()) {
            continue; // lower-savings alternative for a resource already planned
        }
        step_no += 1;
        let alternatives: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|g| g.id != f.id && ScanReport::resource_key(g) == key)
            .collect();
        let _ = writeln!(o, "\n# {}", "-".repeat(77));
        let _ = writeln!(o, "# [{step_no}] {}", f.title);
        let _ = writeln!(
            o,
            "#     {} | saves ~{}/mo | confidence {} | risk {} | account {} | {}",
            f.detector,
            fmt_usd(f.monthly_savings),
            f.confidence,
            f.risk,
            f.resource.account_id,
            f.resource.region
        );
        for e in &f.evidence {
            let _ = writeln!(o, "#     evidence: {e}");
        }
        for n in &f.remediation.notes {
            let _ = writeln!(o, "#     note: {n}");
        }
        for a in &alternatives {
            let _ = writeln!(
                o,
                "#     alternative ({}): {} (~{}/mo)",
                a.detector,
                a.remediation.summary,
                fmt_usd(a.monthly_savings)
            );
        }
        let lines: Vec<String> = f
            .remediation
            .actions
            .iter()
            .flat_map(|a| action_lines(f, a))
            .collect();
        match &f.iac {
            Some(iac) => {
                let _ = writeln!(
                    o,
                    "# IaC-managed ({} via tag {}): commands disabled, see remediation-iac.md step {step_no}",
                    iac.tool.label(),
                    iac.evidence_tag
                );
                for l in &lines {
                    let _ = writeln!(o, "#   {}", l.trim_start_matches("# "));
                }
            }
            None if !has_command(&lines) => {
                for l in &lines {
                    let _ = writeln!(o, "{l}");
                }
            }
            None => {
                let _ = writeln!(
                    o,
                    "if step {step_no} {} {}; then",
                    sh_quote(&f.resource.account_id),
                    sh_quote(&f.title)
                );
                // Heredoc bodies and terminators must not be indented.
                let mut in_heredoc = false;
                for l in &lines {
                    if in_heredoc {
                        let _ = writeln!(o, "{l}");
                        in_heredoc = l != "JSON";
                    } else {
                        let _ = writeln!(o, "  {l}");
                        in_heredoc = l.ends_with("<<'JSON'");
                    }
                }
                let _ = writeln!(o, "fi");
            }
        }
    }
    if step_no == 0 {
        o.push_str("\nlog \"Nothing to remediate.\"\n");
    } else {
        o.push_str("\nlog \"\"\nlog \"Done. Review AWS Cost Explorer in 24-48h to confirm the savings.\"\n");
    }
    o
}

/// What to change in code for an IaC-managed resource.
fn iac_hint(owner: &IacOwner, action: &Action) -> String {
    match owner.tool {
        IacTool::Terraform => match action {
            Action::DeleteVolume { .. } => "Remove the `aws_ebs_volume` (and its `aws_volume_attachment`); `terraform plan` should show 1 to destroy. Add an `aws_ebs_snapshot` first if the data matters.".into(),
            Action::ModifyVolume { volume_type, iops, throughput, .. } => format!(
                "Set `type = \"{volume_type}\"`{}{} on the `aws_ebs_volume` / `root_block_device` / `ebs_block_device`. Applied in place.",
                iops.map(|i| format!(", `iops = {i}`")).unwrap_or_default(),
                throughput.map(|t| format!(", `throughput = {t}`")).unwrap_or_default()
            ),
            Action::DeleteSnapshot { .. } | Action::ArchiveSnapshot { .. } => "Remove the `aws_ebs_snapshot` resource (or set `storage_tier = \"archive\"`).".into(),
            Action::ReleaseAddress { .. } => "Remove the unused `aws_eip`.".into(),
            Action::DeleteLoadBalancer { .. } => "Remove the `aws_lb` with its `aws_lb_listener`s and `aws_lb_target_group`s (set `enable_deletion_protection = false` first if enabled).".into(),
            Action::StopInstance { .. } => "Remove the `aws_instance`, or manage its state with `aws_ec2_instance_state { state = \"stopped\" }`.".into(),
            Action::ChangeInstanceType { target_type, .. } => format!("Set `instance_type = \"{target_type}\"` on the `aws_instance` / launch template (Graviton targets need an arm64 AMI)."),
            Action::StopDbInstance { .. } => "Remove the `aws_db_instance` with `skip_final_snapshot = false` and a `final_snapshot_identifier`.".into(),
            Action::ModifyDbInstanceClass { target_class, .. } => format!("Set `instance_class = \"{target_class}\"` on the `aws_db_instance` (keep `apply_immediately = false` to use the maintenance window)."),
            Action::CreateGatewayEndpoint { vpc_id, service_name, route_table_ids } => format!(
                "Add:\n\n```hcl\nresource \"aws_vpc_endpoint\" \"{svc}\" {{\n  vpc_id            = \"{vpc_id}\" # or a reference\n  service_name      = \"{service_name}\"\n  vpc_endpoint_type = \"Gateway\"\n  route_table_ids   = [{rts}]\n}}\n```\n\n(The community `terraform-aws-modules/vpc` module has `enable_s3_endpoint`-style inputs in its `vpc-endpoints` submodule.)",
                svc = service_name.rsplit('.').next().unwrap_or("endpoint"),
                rts = route_table_ids.iter().map(|r| format!("\"{r}\"")).collect::<Vec<_>>().join(", ")
            ),
            Action::DeleteEksCluster { .. } => "Remove the `aws_eks_cluster` and `aws_eks_node_group` resources (or the `module \"eks\"` block) and `terraform apply`.".into(),
            Action::PutLogRetention { retention_days, .. } => format!("Set `retention_in_days = {retention_days}` on the `aws_cloudwatch_log_group` (import it first if Lambda/ECS created it implicitly)."),
            Action::PutBucketLifecycle { transition_days, .. } => format!(
                "Add an `aws_s3_bucket_lifecycle_configuration` with a transition to `INTELLIGENT_TIERING` after {transition_days} days and `abort_incomplete_multipart_upload {{ days_after_initiation = 7 }}`."
            ),
            Action::EnableBucketKey { .. } => "Set `bucket_key_enabled = true` in the `rule` of the `aws_s3_bucket_server_side_encryption_configuration` (keep the same `kms_master_key_id`).".into(),
            Action::Manual { description } => description.clone(),
        },
        IacTool::CloudFormation | IacTool::Cdk => {
            let what = match action {
                Action::DeleteVolume { .. } => "Remove the `AWS::EC2::Volume` (DeletionPolicy: Snapshot keeps a backup).".to_owned(),
                Action::ModifyVolume { volume_type, .. } => format!("Set `VolumeType: {volume_type}` on the `AWS::EC2::Volume` / BlockDeviceMappings."),
                Action::DeleteLoadBalancer { .. } => "Remove the `AWS::ElasticLoadBalancingV2::LoadBalancer` and its listeners/target groups.".to_owned(),
                Action::ChangeInstanceType { target_type, .. } => format!("Set `InstanceType: {target_type}`."),
                Action::ModifyDbInstanceClass { target_class, .. } => format!("Set `DBInstanceClass: {target_class}` on the `AWS::RDS::DBInstance`."),
                Action::CreateGatewayEndpoint { service_name, .. } => format!("Add an `AWS::EC2::VPCEndpoint` with `VpcEndpointType: Gateway`, `ServiceName: {service_name}` and the private `RouteTableIds`."),
                Action::DeleteEksCluster { .. } => "Remove the `AWS::EKS::Cluster` / `AWS::EKS::Nodegroup` (or delete the stack).".to_owned(),
                Action::PutLogRetention { retention_days, .. } => format!("Set `RetentionInDays: {retention_days}` on the `AWS::Logs::LogGroup`."),
                Action::ReleaseAddress { .. } => "Remove the `AWS::EC2::EIP`.".to_owned(),
                Action::EnableBucketKey { .. } => "Set `BucketKeyEnabled: true` in the `AWS::S3::Bucket` `BucketEncryption.ServerSideEncryptionConfiguration` rule (CDK: `bucketKeyEnabled: true`).".to_owned(),
                _ => "Make the equivalent change in the template.".to_owned(),
            };
            format!(
                "{what} Stack `{}`.{}",
                owner.owner.as_deref().unwrap_or("?"),
                if owner.tool == IacTool::Cdk { " Change the CDK construct, then `cdk diff` / `cdk deploy`." } else { " Deploy a change set and review it." }
            )
        }
        IacTool::Kubernetes => match action {
            Action::DeleteVolume { .. } => format!(
                "Created by the EBS CSI driver for {}. If the PVC is gone and the PV reclaim policy is Retain, delete the PV object; otherwise delete the PVC.",
                owner.owner.as_deref().unwrap_or("a PVC")
            ),
            Action::DeleteLoadBalancer { .. } => "Created by the AWS Load Balancer Controller: delete the owning Ingress/Service, or the controller will recreate it.".into(),
            _ => "Owned by a Kubernetes controller: change the Kubernetes object, not the AWS resource.".into(),
        },
        IacTool::Pulumi | IacTool::Eksctl | IacTool::Other => format!(
            "Managed by {}{}: make this change in its source of truth.",
            owner.tool.label(),
            owner.owner.as_deref().map(|o| format!(" (`{o}`)")).unwrap_or_default()
        ),
    }
}

/// Markdown notes for IaC-managed findings (`remediation-iac.md`).
pub fn iac_notes(r: &ScanReport) -> String {
    let mut o = String::from("# cloudsweep: IaC remediation notes\n\n");
    o.push_str(
        "These resources carry tags showing they are owned by infrastructure-as-code or a \
         Kubernetes controller. Changing them with the AWS CLI would cause drift (or be undone \
         on the next apply), so `remediation.sh` leaves their commands commented out. Make the \
         change below in code and let your normal review/apply pipeline roll it out.\n\n",
    );
    let mut seen = BTreeSet::new();
    let mut step_no = 0;
    let mut any = false;
    for f in &r.findings {
        if !seen.insert(ScanReport::resource_key(f)) {
            continue;
        }
        step_no += 1;
        let Some(iac) = &f.iac else { continue };
        any = true;
        let _ = writeln!(o, "## Step {step_no}: {}\n", f.title);
        let _ = writeln!(
            o,
            "- **Owner:** {} (tag `{}`){}",
            iac.tool.label(),
            iac.evidence_tag,
            iac.owner
                .as_deref()
                .map(|w| format!(", `{w}`"))
                .unwrap_or_default()
        );
        let _ = writeln!(
            o,
            "- **Resource:** {} `{}` in {} / {}",
            f.resource.kind.label(),
            f.resource.id,
            f.resource.account_id,
            f.resource.region
        );
        let _ = writeln!(o, "- **Saves:** ~{}/mo", fmt_usd(f.monthly_savings));
        for a in &f.remediation.actions {
            let _ = writeln!(o, "- **Change:** {}", iac_hint(iac, a));
        }
        o.push('\n');
    }
    if !any {
        o.push_str("_No IaC-managed resources among the findings._\n");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("vol-0abc"), "vol-0abc");
        assert_eq!(sh_quote("/ecs/payments-api"), "/ecs/payments-api");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote(""), "''");
    }

    #[test]
    fn graviton_detection() {
        assert!(is_graviton("m7g.large"));
        assert!(is_graviton("c7gn.xlarge"));
        assert!(!is_graviton("m5.large"));
        assert!(!is_graviton("m5zn.large"));
    }
}
