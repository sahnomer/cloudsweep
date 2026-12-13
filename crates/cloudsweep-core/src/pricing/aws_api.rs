//! Pure helpers for the AWS Pricing API (`pricing:GetProducts`).
//!
//! The SDK call lives in `cloudsweep-aws`; building filters and parsing the `PriceList`
//! documents is here so it is unit-testable without AWS.

use serde_json::Value;

/// `TermMatch` filters selecting the Linux, shared-tenancy, on-demand price of an EC2 type.
pub fn ec2_filters(region: &str, instance_type: &str) -> Vec<(&'static str, String)> {
    vec![
        ("regionCode", region.to_owned()),
        ("instanceType", instance_type.to_owned()),
        ("operatingSystem", "Linux".to_owned()),
        ("tenancy", "Shared".to_owned()),
        ("preInstalledSw", "NA".to_owned()),
        ("capacitystatus", "Used".to_owned()),
    ]
}

/// `TermMatch` filters for a single-AZ RDS MySQL instance class.
pub fn rds_filters(region: &str, class: &str) -> Vec<(&'static str, String)> {
    vec![
        ("regionCode", region.to_owned()),
        ("instanceType", class.to_owned()),
        ("databaseEngine", "MySQL".to_owned()),
        ("deploymentOption", "Single-AZ".to_owned()),
    ]
}

/// Extract the hourly on-demand USD price from one `PriceList` JSON document.
///
/// Shape: `terms.OnDemand.<offer>.priceDimensions.<dim>.{unit, pricePerUnit.USD}`.
pub fn parse_on_demand_hourly_usd(price_list_item: &str) -> Option<f64> {
    let doc: Value = serde_json::from_str(price_list_item).ok()?;
    let on_demand = doc.get("terms")?.get("OnDemand")?.as_object()?;
    on_demand
        .values()
        .filter_map(|offer| offer.get("priceDimensions")?.as_object())
        .flat_map(|dims| dims.values())
        .filter(|dim| {
            dim.get("unit")
                .and_then(Value::as_str)
                .is_some_and(|u| u.eq_ignore_ascii_case("Hrs"))
        })
        .filter_map(|dim| {
            dim.get("pricePerUnit")?
                .get("USD")?
                .as_str()?
                .parse::<f64>()
                .ok()
        })
        .find(|p| *p > 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITEM: &str = r#"{
      "product": {"productFamily": "Compute Instance",
        "attributes": {"instanceType": "m5.large", "regionCode": "eu-west-1", "operatingSystem": "Linux"},
        "sku": "ABCDEF123"},
      "serviceCode": "AmazonEC2",
      "terms": {"OnDemand": {"ABCDEF123.JRTCKXETXF": {
        "priceDimensions": {"ABCDEF123.JRTCKXETXF.6YS6EN2CT7": {
          "unit": "Hrs", "endRange": "Inf", "beginRange": "0",
          "description": "$0.107 per On Demand Linux m5.large Instance Hour",
          "pricePerUnit": {"USD": "0.1070000000"}}},
        "sku": "ABCDEF123", "effectiveDate": "2026-11-01T00:00:00Z", "offerTermCode": "JRTCKXETXF"}}},
      "version": "20261101000000", "publicationDate": "2026-11-01T00:00:00Z"
    }"#;

    #[test]
    fn parses_hourly_price() {
        assert_eq!(parse_on_demand_hourly_usd(ITEM), Some(0.107));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_on_demand_hourly_usd("{}"), None);
        assert_eq!(parse_on_demand_hourly_usd("not json"), None);
    }

    #[test]
    fn builds_filters() {
        let f = ec2_filters("eu-west-1", "m5.large");
        assert!(f.contains(&("instanceType", "m5.large".to_owned())));
        assert!(f.contains(&("regionCode", "eu-west-1".to_owned())));
    }
}
