//! Idle ALB/NLB: no registered targets and/or (almost) no traffic.

use super::{DetectContext, Detector};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::MetricKind;
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

#[derive(Debug, Default, Clone, Copy)]
pub struct IdleLoadBalancer;

impl Detector for IdleLoadBalancer {
    fn id(&self) -> &'static str {
        "idle-load-balancer"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::LoadBalancer]
    }

    fn summary(&self) -> &'static str {
        "ALBs/NLBs with no registered targets or ~0 requests over the lookback window"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let inv = ctx.inventory;
        inv.load_balancers
            .iter()
            .filter(|lb| lb.state == "active")
            .filter_map(|lb| {
                let tgs: Vec<_> = inv
                    .target_groups
                    .iter()
                    .filter(|tg| tg.load_balancer_arns.contains(&lb.arn))
                    .collect();
                let registered: u32 = tgs.iter().map(|t| t.registered_targets).sum();
                let healthy: u32 = tgs.iter().map(|t| t.healthy_targets).sum();
                let kind = match lb.lb_type.as_str() {
                    "application" => Some(MetricKind::AlbRequestCount),
                    "network" => Some(MetricKind::NlbNewFlowCount),
                    _ => None,
                };
                let traffic = kind
                    .and_then(|k| ctx.metric(&lb.account_id, &lb.region, k, &lb.name))
                    .map(|s| s.values().iter().sum::<f64>());
                let no_targets = registered == 0;
                let no_traffic = traffic.is_some_and(|t| t <= ctx.thresholds.idle_lb_requests);
                if !no_targets && !no_traffic {
                    return None;
                }
                let confidence = if no_targets && no_traffic {
                    Confidence::High
                } else if no_targets && traffic.is_some() {
                    // No targets but traffic arrives: clients are getting 503s. Investigate.
                    Confidence::Low
                } else {
                    Confidence::Medium
                };
                let cost = ctx
                    .pricing
                    .monthly(&lb.region, &PriceKey::LoadBalancerHour(lb.lb_type.clone()))
                    .unwrap_or(0.0);
                let unit = if lb.lb_type == "network" {
                    "new flows"
                } else {
                    "requests"
                };
                let mut b = FindingBuilder::new(
                    self.id(),
                    ResourceRef {
                        kind: ResourceKind::LoadBalancer,
                        id: lb.arn.clone(),
                        account_id: lb.account_id.clone(),
                        region: lb.region.clone(),
                        name: Some(lb.name.clone()),
                        created: lb.created_time,
                    },
                    format!(
                        "Idle {} load balancer {} costs {}/mo",
                        lb.lb_type,
                        lb.name,
                        fmt_usd(cost)
                    ),
                )
                .explanation(
                    "Load balancers bill per hour plus capacity units even with no traffic. One \
                     with no targets cannot serve requests at all.",
                )
                .evidence(format!(
                    "{} target group(s), {registered} registered / {healthy} healthy targets",
                    tgs.len()
                ))
                .cost(cost, cost)
                .confidence(confidence)
                .risk(Risk::Medium)
                .remediation(
                    "Delete the load balancer after confirming no DNS record points at it",
                    vec![Action::DeleteLoadBalancer {
                        arn: lb.arn.clone(),
                    }],
                )
                .note(
                    "Check Route 53 / external DNS for CNAME/alias records targeting its DNS name.",
                )
                .driver(CostDriver::new(UsageFamily::LoadBalancer))
                .tags(&lb.tags);
                b = match traffic {
                    Some(t) => b.evidence(format!(
                        "{t:.0} {unit} in the last {} days",
                        ctx.thresholds.lookback_days
                    )),
                    None => b.evidence("No CloudWatch traffic data"),
                };
                if let Some(dns) = &lb.dns_name {
                    b = b.evidence(format!("DNS name {dns}"));
                }
                Some(b.build())
            })
            .collect()
    }
}
