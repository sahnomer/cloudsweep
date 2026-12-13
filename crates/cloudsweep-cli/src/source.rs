//! Turn `SourceArgs` into an `Inventory` and a pricing provider.

use std::sync::Arc;

use chrono::Utc;
use cloudsweep_core::inventory::fixture::FixtureInventory;
use cloudsweep_core::{CollectOptions, Inventory, PriceTable, PricingProvider, collect};
use tracing::info;

use crate::cli::SourceArgs;

pub fn base_pricing(args: &SourceArgs) -> anyhow::Result<Arc<dyn PricingProvider>> {
    Ok(Arc::new(match &args.price_table {
        Some(p) => PriceTable::from_path(p)?,
        None => PriceTable::embedded(),
    }))
}

/// Collect the inventory (fixture or live) and resolve pricing.
pub async fn load(
    args: &SourceArgs,
    lookback_days: i64,
) -> anyhow::Result<(Inventory, Arc<dyn PricingProvider>)> {
    let base = base_pricing(args)?;

    if let Some(path) = &args.fixture {
        let fx = FixtureInventory::from_path(path)?;
        let now = args.now.or(fx.captured_at()).unwrap_or_else(Utc::now);
        let mut opts = CollectOptions::new(now);
        opts.lookback_days = lookback_days;
        opts.cost_explorer = !args.no_cost_explorer;
        if !args.regions.is_empty() {
            opts.regions = args.regions.clone();
        }
        info!(fixture = %path.display(), region = fx.region(), "loading fixture");
        return Ok((collect(&fx, &opts).await, base));
    }
    live(args, lookback_days, base).await
}

#[cfg(feature = "live")]
async fn live(
    args: &SourceArgs,
    lookback_days: i64,
    base: Arc<dyn PricingProvider>,
) -> anyhow::Result<(Inventory, Arc<dyn PricingProvider>)> {
    use anyhow::Context as _;
    use cloudsweep_aws::LiveInventory;

    let now = args.now.unwrap_or_else(Utc::now);
    let profiles: Vec<Option<&str>> = if args.profiles.is_empty() {
        vec![None]
    } else {
        args.profiles.iter().map(|p| Some(p.as_str())).collect()
    };

    let mut merged: Option<Inventory> = None;
    let mut first_live: Option<LiveInventory> = None;
    for profile in profiles {
        let live = LiveInventory::connect(profile)
            .await
            .with_context(|| format!("connecting with profile {}", profile.unwrap_or("default")))?;
        let mut opts = CollectOptions::new(now);
        opts.lookback_days = lookback_days;
        opts.cost_explorer = !args.no_cost_explorer;
        opts.regions = if args.all_regions {
            live.enabled_regions().await?
        } else {
            args.regions.clone()
        };
        info!(
            profile = profile.unwrap_or("default"),
            account = %cloudsweep_core::AwsInventory::account_id(&live),
            regions = ?opts.regions,
            "scanning account"
        );
        let inv = collect(&live, &opts).await;
        match &mut merged {
            Some(m) => m.merge(inv),
            None => merged = Some(inv),
        }
        first_live.get_or_insert(live);
    }
    let inventory = merged.expect("at least one profile");

    let pricing: Arc<dyn PricingProvider> = match (&first_live, args.pricing_api) {
        (Some(live), true) => {
            let overlay =
                cloudsweep_aws::pricing::fetch_pricing_overlay(live, &inventory, base).await;
            info!(
                prices = overlay.len(),
                "fetched exact prices from the AWS Pricing API"
            );
            Arc::new(overlay)
        }
        _ => base,
    };
    Ok((inventory, pricing))
}

#[cfg(not(feature = "live"))]
async fn live(
    _args: &SourceArgs,
    _lookback_days: i64,
    _base: Arc<dyn PricingProvider>,
) -> anyhow::Result<(Inventory, Arc<dyn PricingProvider>)> {
    anyhow::bail!(
        "this build has no live AWS support (built without the `live` feature); pass --fixture <aws.json>"
    )
}
