//! Detect whether a resource is owned by an IaC tool or a controller, from its tags.
//!
//! Deleting a Terraform-managed volume with the CLI just makes the next `terraform apply`
//! recreate it (or fail). The plan therefore comments such commands out and points the
//! reviewer at the code instead.

use serde::{Deserialize, Serialize};

use crate::model::Tags;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacTool {
    Terraform,
    CloudFormation,
    Cdk,
    Pulumi,
    Eksctl,
    /// Created by a Kubernetes controller (EBS CSI driver, AWS Load Balancer Controller).
    Kubernetes,
    Other,
}

impl IacTool {
    pub fn label(self) -> &'static str {
        match self {
            Self::Terraform => "Terraform",
            Self::CloudFormation => "CloudFormation",
            Self::Cdk => "AWS CDK",
            Self::Pulumi => "Pulumi",
            Self::Eksctl => "eksctl",
            Self::Kubernetes => "Kubernetes controller",
            Self::Other => "IaC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacOwner {
    pub tool: IacTool,
    /// The tag that revealed ownership, as `key=value`.
    pub evidence_tag: String,
    /// Stack / project / workspace / owning k8s object, when known.
    pub owner: Option<String>,
}

fn tag_ci<'a>(tags: &'a Tags, key: &str) -> Option<(&'a String, &'a String)> {
    tags.iter().find(|(k, _)| k.eq_ignore_ascii_case(key))
}

/// Inspect tags for well-known ownership markers.
pub fn detect_iac(tags: &Tags) -> Option<IacOwner> {
    let owner = |tool, k: &String, v: &String, owner: Option<String>| IacOwner {
        tool,
        evidence_tag: format!("{k}={v}"),
        owner,
    };

    if let Some((k, v)) = tags.get_key_value("aws:cloudformation:stack-name") {
        let tool = if tags.keys().any(|k| k.starts_with("aws:cdk:")) {
            IacTool::Cdk
        } else {
            IacTool::CloudFormation
        };
        return Some(owner(tool, k, v, Some(v.clone())));
    }
    if let Some((k, v)) = tags.get_key_value("alpha.eksctl.io/cluster-name") {
        return Some(owner(IacTool::Eksctl, k, v, Some(v.clone())));
    }
    if let Some((k, v)) = tags.get_key_value("kubernetes.io/created-for/pvc/name") {
        let ns = tags
            .get("kubernetes.io/created-for/pvc/namespace")
            .map(|ns| format!("{ns}/"))
            .unwrap_or_default();
        return Some(owner(
            IacTool::Kubernetes,
            k,
            v,
            Some(format!("pvc {ns}{v}")),
        ));
    }
    if let Some((k, v)) = tags.get_key_value("elbv2.k8s.aws/cluster") {
        let stack = tags.get("ingress.k8s.aws/stack").cloned();
        return Some(owner(IacTool::Kubernetes, k, v, stack.or(Some(v.clone()))));
    }
    for key in ["pulumi:project", "pulumi:stack"] {
        if let Some((k, v)) = tag_ci(tags, key) {
            return Some(owner(IacTool::Pulumi, k, v, Some(v.clone())));
        }
    }
    for key in [
        "managed-by",
        "managedby",
        "managed_by",
        "provisioner",
        "iac",
    ] {
        if let Some((k, v)) = tag_ci(tags, key) {
            let lower = v.to_ascii_lowercase();
            let tool = if lower.contains("terraform") || lower.contains("opentofu") {
                IacTool::Terraform
            } else if lower.contains("pulumi") {
                IacTool::Pulumi
            } else if lower.contains("cloudformation") {
                IacTool::CloudFormation
            } else if lower.contains("cdk") {
                IacTool::Cdk
            } else {
                IacTool::Other
            };
            let workspace = tag_ci(tags, "terraform:workspace")
                .or_else(|| tag_ci(tags, "tf-workspace"))
                .map(|(_, v)| v.clone());
            return Some(owner(tool, k, v, workspace));
        }
    }
    if let Some((k, v)) = tag_ci(tags, "terraform")
        && !matches!(v.to_ascii_lowercase().as_str(), "false" | "no" | "0")
    {
        return Some(owner(IacTool::Terraform, k, v, None));
    }
    if let Some((k, v)) = tags
        .iter()
        .find(|(k, _)| k.starts_with("terraform:") || k.starts_with("tf:"))
    {
        return Some(owner(IacTool::Terraform, k, v, None));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn detects_cloudformation_and_cdk() {
        let cfn = detect_iac(&tags(&[("aws:cloudformation:stack-name", "web")])).unwrap();
        assert_eq!(cfn.tool, IacTool::CloudFormation);
        assert_eq!(cfn.owner.as_deref(), Some("web"));
        let cdk = detect_iac(&tags(&[
            ("aws:cloudformation:stack-name", "web"),
            ("aws:cdk:path", "Web/Bucket"),
        ]))
        .unwrap();
        assert_eq!(cdk.tool, IacTool::Cdk);
    }

    #[test]
    fn detects_terraform_variants() {
        for t in [
            tags(&[("ManagedBy", "Terraform")]),
            tags(&[("terraform", "true")]),
            tags(&[("managed-by", "opentofu")]),
        ] {
            assert_eq!(detect_iac(&t).unwrap().tool, IacTool::Terraform, "{t:?}");
        }
        assert!(detect_iac(&tags(&[("terraform", "false")])).is_none());
    }

    #[test]
    fn detects_kubernetes_controllers() {
        let pvc = detect_iac(&tags(&[
            ("kubernetes.io/created-for/pvc/name", "data-postgres-0"),
            ("kubernetes.io/created-for/pvc/namespace", "db"),
        ]))
        .unwrap();
        assert_eq!(pvc.tool, IacTool::Kubernetes);
        assert_eq!(pvc.owner.as_deref(), Some("pvc db/data-postgres-0"));
    }

    #[test]
    fn untagged_is_unmanaged() {
        assert!(detect_iac(&tags(&[("Name", "scratch"), ("team", "data")])).is_none());
    }
}
