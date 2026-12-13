//! NAT gateways processing heavy traffic in a VPC with no S3/DynamoDB gateway endpoint.
//!
//! Gateway endpoints for S3 and DynamoDB are free. Without them, every byte to those
//! services from private subnets is billed as NAT data processing ($0.045+/GB).

use std::collections::BTreeSet;

use super::{DetectContext, Detector, GIB};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::{MetricKind, NatGateway};
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

#[derive(Debug, Default, Clone, Copy)]
pub struct NatGatewayMissingEndpoint;

/// Human-readable size (`27.4 TB`, `850 GB`).
fn human_gb(gb: f64) -> String {
    if gb >= 1024.0 {
        format!("{:.1} TB", gb / 1024.0)
    } else {
        format!("{gb:.0} GB")
    }
}

impl NatGatewayMissingEndpoint {
    /// Monthly GB processed (bytes in from source + from destination), extrapolated.
    fn processed_gb_month(ctx: &DetectContext<'_>, nat: &NatGateway) -> Option<(f64, usize)> {
        let get = |k| ctx.metric(&nat.account_id, &nat.region, k, &nat.nat_gateway_id);
        let (src, dst) = (
            get(MetricKind::NatBytesInFromSource),
            get(MetricKind::NatBytesInFromDestination),
        );
        if src.is_none() && dst.is_none() {
            return None;
        }
        let sum = |s: Option<&crate::model::MetricSeries>| {
            s.map(|s| s.values().iter().sum::<f64>()).unwrap_or(0.0)
        };
        let days = src
            .map(|s| s.points.len())
            .max(dst.map(|s| s.points.len()))
            .unwrap_or(0)
            .max(1);
        let gb = (sum(src) + sum(dst)) / GIB;
        Some((gb * 30.0 / days as f64, days))
    }
}

impl Detector for NatGatewayMissingEndpoint {
    fn id(&self) -> &'static str {
        "nat-gateway-missing-gateway-endpoint"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::NatGatewayBytes]
    }

    fn summary(&self) -> &'static str {
        "NAT gateways with heavy data processing in VPCs lacking free S3/DynamoDB gateway endpoints"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let inv = ctx.inventory;
        let t = ctx.thresholds;
        inv.nat_gateways
            .iter()
            .filter(|n| n.state == "available")
            .filter_map(|nat| {
                let (gb_month, days) = Self::processed_gb_month(ctx, nat)?;
                if gb_month < t.nat_heavy_gb_month {
                    return None;
                }
                let same_vpc = |acct: &str, region: &str, vpc: &str| {
                    acct == nat.account_id && region == nat.region && vpc == nat.vpc_id
                };
                // Route tables that send traffic through this NAT.
                let nat_rts: BTreeSet<&str> = inv
                    .route_tables
                    .iter()
                    .filter(|rt| same_vpc(&rt.account_id, &rt.region, &rt.vpc_id))
                    .filter(|rt| {
                        rt.routes
                            .iter()
                            .any(|r| r.nat_gateway_id.as_deref() == Some(&nat.nat_gateway_id))
                    })
                    .map(|rt| rt.route_table_id.as_str())
                    .collect();
                let uncovered = |service: &str| -> Option<Vec<String>> {
                    let endpoints: Vec<_> = inv
                        .vpc_endpoints
                        .iter()
                        .filter(|e| same_vpc(&e.account_id, &e.region, &e.vpc_id))
                        .filter(|e| {
                            e.endpoint_type.eq_ignore_ascii_case("Gateway")
                                && e.state.eq_ignore_ascii_case("available")
                                && e.service_suffix() == service
                        })
                        .collect();
                    let covered: BTreeSet<&str> = endpoints
                        .iter()
                        .flat_map(|e| e.route_table_ids.iter().map(String::as_str))
                        .collect();
                    if nat_rts.is_empty() {
                        // Route tables unknown: fall back to "any endpoint in the VPC".
                        return endpoints.is_empty().then(Vec::new);
                    }
                    let missing: Vec<String> = nat_rts
                        .iter()
                        .filter(|rt| !covered.contains(*rt))
                        .map(|rt| (*rt).to_owned())
                        .collect();
                    (!missing.is_empty()).then_some(missing)
                };
                let missing_s3 = uncovered("s3");
                let missing_ddb = uncovered("dynamodb");
                if missing_s3.is_none() && missing_ddb.is_none() {
                    return None;
                }

                let r = nat.region.as_str();
                let hour = ctx.pricing.monthly(r, &PriceKey::NatGatewayHour).unwrap_or(0.0);
                let per_gb = ctx.pricing.price(r, &PriceKey::NatGatewayGb).unwrap_or(0.0);
                let processing = gb_month * per_gb;
                let cost = hour + processing;
                let savings = processing * t.nat_s3_share;
                let services: Vec<&str> = [
                    missing_s3.as_ref().map(|_| "S3"),
                    missing_ddb.as_ref().map(|_| "DynamoDB"),
                ]
                .into_iter()
                .flatten()
                .collect();

                let mut b = FindingBuilder::new(
                    self.id(),
                    ResourceRef {
                        kind: ResourceKind::NatGateway,
                        id: nat.nat_gateway_id.clone(),
                        account_id: nat.account_id.clone(),
                        region: nat.region.clone(),
                        name: nat.tags.get("Name").cloned(),
                        created: nat.create_time,
                    },
                    format!(
                        "NAT gateway {} processes ~{}/mo with no {} gateway endpoint in {}",
                        nat.nat_gateway_id,
                        human_gb(gb_month),
                        services.join("/"),
                        nat.vpc_id
                    ),
                )
                .explanation(format!(
                    "Traffic from private subnets to {} goes through the NAT gateway and is billed \
                     as data processing. Gateway endpoints for S3 and DynamoDB are free and take \
                     that traffic off the NAT.",
                    services.join(" and ")
                ))
                .evidence(format!(
                    "~{} processed per month ({days} days of BytesInFromSource + BytesInFromDestination), {} of NAT data processing",
                    human_gb(gb_month),
                    fmt_usd(processing)
                ))
                .cost(cost, savings)
                .confidence(Confidence::Medium)
                .risk(Risk::Low)
                .driver(CostDriver::new(UsageFamily::NatGatewayBytes))
                .tags(&nat.tags);

                if !nat_rts.is_empty() {
                    b = b.evidence(format!(
                        "Route tables via this NAT: {}",
                        nat_rts.iter().copied().collect::<Vec<_>>().join(", ")
                    ));
                }
                let mut actions = Vec::new();
                for (svc, missing) in [("s3", &missing_s3), ("dynamodb", &missing_ddb)] {
                    if let Some(rts) = missing {
                        b = b.evidence(format!(
                            "No {svc} gateway endpoint on {}",
                            if rts.is_empty() {
                                format!("any route table in {}", nat.vpc_id)
                            } else {
                                rts.join(", ")
                            }
                        ));
                        actions.push(Action::CreateGatewayEndpoint {
                            vpc_id: nat.vpc_id.clone(),
                            service_name: format!("com.amazonaws.{r}.{svc}"),
                            route_table_ids: rts.clone(),
                        });
                    }
                }
                let buckets: Vec<_> = inv
                    .buckets
                    .iter()
                    .filter(|bk| bk.account_id == nat.account_id && bk.region == nat.region)
                    .collect();
                if !buckets.is_empty() {
                    let sizes: f64 = buckets
                        .iter()
                        .filter_map(|bk| {
                            ctx.metric(&bk.account_id, &bk.region, MetricKind::S3BucketSizeStandard, &bk.name)
                                .and_then(|s| s.points.last().map(|(_, v)| *v))
                        })
                        .sum();
                    b = b.evidence(format!(
                        "{} S3 bucket(s) in {r} ({} stored) are reachable from this VPC only through the NAT",
                        buckets.len(),
                        human_gb(sizes / GIB)
                    ));
                }
                Some(b.remediation(
                    format!("Create free {} gateway endpoint(s) on the NAT route tables", services.join("/")),
                    actions,
                )
                .note(format!(
                    "Savings assume {:.0}% of NAT traffic is S3/DynamoDB (tune `nat_s3_share`); VPC Flow Logs \
                     filtered on the S3 prefix list give the exact share.",
                    t.nat_s3_share * 100.0
                ))
                .note("Bucket policies that allow by aws:SourceIp (the NAT EIP) will deny endpoint traffic: switch them to aws:SourceVpce first.")
                .build())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::{Inventory, Route, RouteTable, Tags, VpcEndpoint, metric_query_id};
    use crate::pricing::PriceTable;

    fn inventory(with_endpoint: bool) -> Inventory {
        let mut inv = Inventory::empty(now());
        inv.nat_gateways = vec![NatGateway {
            account_id: ACCT.into(),
            region: REGION.into(),
            nat_gateway_id: "nat-0abc".into(),
            vpc_id: "vpc-123".into(),
            subnet_id: Some("subnet-pub".into()),
            state: "available".into(),
            connectivity_type: Some("public".into()),
            create_time: days_ago(400),
            tags: Tags::new(),
        }];
        inv.route_tables = vec![RouteTable {
            account_id: ACCT.into(),
            region: REGION.into(),
            route_table_id: "rtb-private".into(),
            vpc_id: "vpc-123".into(),
            routes: vec![Route {
                destination_cidr_block: Some("0.0.0.0/0".into()),
                destination_prefix_list_id: None,
                gateway_id: None,
                nat_gateway_id: Some("nat-0abc".into()),
                state: Some("active".into()),
            }],
            associated_subnet_ids: vec!["subnet-a".into()],
            is_main: false,
            tags: Tags::new(),
        }];
        let ep = |svc: &str| VpcEndpoint {
            account_id: ACCT.into(),
            region: REGION.into(),
            vpc_endpoint_id: format!("vpce-{svc}"),
            vpc_id: "vpc-123".into(),
            service_name: format!("com.amazonaws.eu-west-1.{svc}"),
            endpoint_type: "Gateway".into(),
            state: "available".into(),
            route_table_ids: vec!["rtb-private".into()],
            tags: Tags::new(),
        };
        inv.vpc_endpoints = vec![ep("dynamodb")];
        if with_endpoint {
            inv.vpc_endpoints.push(ep("s3"));
        }
        // 14 days x 1 TiB/day
        let tib = 1024.0 * GIB;
        inv.metrics.insert(
            ACCT,
            REGION,
            daily(
                &metric_query_id(MetricKind::NatBytesInFromDestination, "nat-0abc"),
                &[tib; 14],
            ),
        );
        inv
    }

    fn run(inv: &Inventory) -> Vec<Finding> {
        let p = PriceTable::embedded();
        let t = Thresholds::default();
        NatGatewayMissingEndpoint.detect(&DetectContext {
            inventory: inv,
            pricing: &p,
            thresholds: &t,
            now: now(),
        })
    }

    #[test]
    fn flags_missing_s3_endpoint() {
        let f = run(&inventory(false));
        assert_eq!(f.len(), 1);
        assert!(
            f[0].title.contains("no S3 gateway endpoint in vpc-123"),
            "{}",
            f[0].title
        );
        assert!(f[0].title.contains("30.0 TB"));
        // 30 TiB * 1024 * $0.048 * 50%
        assert!((f[0].monthly_savings - 30.0 * 1024.0 * 0.048 * 0.5).abs() < 0.01);
        assert!(matches!(
            &f[0].remediation.actions[0],
            Action::CreateGatewayEndpoint { route_table_ids, service_name, .. }
                if route_table_ids == &vec!["rtb-private".to_string()] && service_name.ends_with(".s3")
        ));
    }

    #[test]
    fn endpoint_present_means_no_finding() {
        assert!(run(&inventory(true)).is_empty());
    }

    #[test]
    fn endpoint_not_on_nat_route_table_is_still_missing() {
        let mut inv = inventory(true);
        inv.vpc_endpoints
            .iter_mut()
            .find(|e| e.service_suffix() == "s3")
            .unwrap()
            .route_table_ids = vec!["rtb-public".into()];
        assert_eq!(run(&inv).len(), 1);
    }
}
