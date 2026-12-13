//! Elastic IPs that are allocated but not associated with anything.

use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
};
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

#[derive(Debug, Default, Clone, Copy)]
pub struct UnassociatedElasticIp;

impl Detector for UnassociatedElasticIp {
    fn id(&self) -> &'static str {
        "unassociated-elastic-ip"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::PublicIpv4]
    }

    fn summary(&self) -> &'static str {
        "Elastic IPs not associated with an instance or network interface"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        ctx.inventory
            .addresses
            .iter()
            .filter(|a| a.association_id.is_none() && a.network_interface_id.is_none())
            .map(|a| {
                let cost = ctx
                    .pricing
                    .monthly(&a.region, &PriceKey::PublicIpv4Hour)
                    .unwrap_or(0.0);
                let id = a
                    .allocation_id
                    .clone()
                    .unwrap_or_else(|| a.public_ip.clone());
                FindingBuilder::new(
                    self.id(),
                    ResourceRef {
                        kind: ResourceKind::ElasticIp,
                        id: id.clone(),
                        account_id: a.account_id.clone(),
                        region: a.region.clone(),
                        name: Some(a.public_ip.clone()),
                        created: None,
                    },
                    format!("Elastic IP {} is not associated with anything", a.public_ip),
                )
                .explanation(
                    "Every public IPv4 address is billed hourly since Feb 2024, whether or not it \
                     is in use. An unassociated EIP serves no traffic.",
                )
                .evidence("AssociationId and NetworkInterfaceId are empty")
                .cost(cost, cost)
                .confidence(Confidence::High)
                .risk(Risk::Low)
                .remediation(
                    "Release the address",
                    vec![Action::ReleaseAddress {
                        allocation_id: id,
                        public_ip: a.public_ip.clone(),
                    }],
                )
                .note(
                    "A released IP cannot be guaranteed back: check partner allowlists and DNS \
                     records that reference it first.",
                )
                .driver(CostDriver::new(UsageFamily::PublicIpv4))
                .tags(&a.tags)
                .build()
            })
            .collect()
    }
}
