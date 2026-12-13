//! Exact on-demand prices from the AWS Pricing API (`pricing:GetProducts`).
//!
//! Only the EC2 and RDS types relevant to an inventory are fetched (current types plus the
//! downsizing / Graviton / current-generation targets the detectors may recommend). The
//! result is an [`OverlayPricing`] that falls back to the on-disk price table for everything
//! else. Pricing API calls are free of charge.

use std::collections::BTreeSet;
use std::sync::Arc;

use aws_sdk_pricing::types::{Filter, FilterType};
use cloudsweep_core::detectors::rightsizing::{
    current_generation, graviton_family, smaller_size, split_type,
};
use cloudsweep_core::model::Inventory;
use cloudsweep_core::pricing::aws_api::{ec2_filters, parse_on_demand_hourly_usd, rds_filters};
use cloudsweep_core::pricing::{OverlayPricing, PriceKey, PricingProvider};
use tracing::{debug, warn};

use crate::LiveInventory;

/// Instance types worth pricing for `t`: itself plus the targets detectors may suggest.
fn related_types(t: &str, rds: bool) -> Vec<String> {
    let prefix = if rds { "db." } else { "" };
    let mut out = vec![t.to_owned()];
    if let Some((family, size)) = split_type(t) {
        let smaller = smaller_size(size);
        if let Some(s) = smaller {
            out.push(format!("{prefix}{family}.{s}"));
        }
        if let Some(g) = graviton_family(family) {
            out.push(format!("{prefix}{g}.{size}"));
            if let Some(s) = smaller {
                out.push(format!("{prefix}{g}.{s}"));
            }
        }
        if let Some(c) = current_generation(family, rds) {
            out.push(format!("{prefix}{c}.{size}"));
        }
    }
    out
}

async fn get_price(
    client: &aws_sdk_pricing::Client,
    service: &str,
    filters: Vec<(&'static str, String)>,
) -> anyhow::Result<Option<f64>> {
    let mut req = client.get_products().service_code(service).max_results(10);
    for (field, value) in filters {
        req = req.filters(
            Filter::builder()
                .r#type(FilterType::TermMatch)
                .field(field)
                .value(value)
                .build()?,
        );
    }
    let out = req.send().await?;
    Ok(out
        .price_list()
        .iter()
        .find_map(|item| parse_on_demand_hourly_usd(item)))
}

/// Build an overlay of exact prices for the EC2/RDS types in `inventory`.
pub async fn fetch_pricing_overlay(
    live: &LiveInventory,
    inventory: &Inventory,
    base: Arc<dyn PricingProvider>,
) -> OverlayPricing {
    // The Pricing API endpoint lives in us-east-1 (also eu-central-1, ap-south-1).
    let client = aws_sdk_pricing::Client::new(&live.regional("us-east-1"));
    let mut ec2: BTreeSet<(String, String)> = BTreeSet::new();
    for i in &inventory.instances {
        for t in related_types(&i.instance_type, false) {
            ec2.insert((i.region.clone(), t));
        }
    }
    let mut rds: BTreeSet<(String, String)> = BTreeSet::new();
    for d in &inventory.db_instances {
        for t in related_types(&d.class, true) {
            rds.insert((d.region.clone(), t));
        }
    }

    let mut overlay = OverlayPricing::new("AWS Pricing API", base);
    for (region, t) in ec2 {
        match get_price(&client, "AmazonEC2", ec2_filters(&region, &t)).await {
            Ok(Some(p)) => overlay.insert(&region, PriceKey::Ec2InstanceHour(t), p),
            Ok(None) => debug!(%region, instance_type = %t, "no Pricing API match"),
            Err(e) => warn!(%region, instance_type = %t, error = %e, "Pricing API lookup failed"),
        }
    }
    for (region, c) in rds {
        match get_price(&client, "AmazonRDS", rds_filters(&region, &c)).await {
            Ok(Some(p)) => overlay.insert(&region, PriceKey::RdsInstanceHour(c), p),
            Ok(None) => debug!(%region, class = %c, "no Pricing API match"),
            Err(e) => warn!(%region, class = %c, error = %e, "Pricing API lookup failed"),
        }
    }
    overlay
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn related_types_cover_detector_targets() {
        let r = related_types("m5.2xlarge", false);
        for want in ["m5.2xlarge", "m5.xlarge", "m7g.2xlarge", "m7g.xlarge"] {
            assert!(r.contains(&want.to_owned()), "{want} missing from {r:?}");
        }
        let r = related_types("db.m4.large", true);
        assert!(r.contains(&"db.m6i.large".to_owned()));
        assert!(r.contains(&"db.m7g.medium".to_owned()));
    }
}
