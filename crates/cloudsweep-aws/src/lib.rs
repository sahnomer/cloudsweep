//! Live, **read-only** AWS access for cloudsweep, built on aws-sdk-rust.
//!
//! - [`LiveInventory`] implements [`cloudsweep_core::AwsInventory`] for one account
//!   (one profile). Multi-account scanning = one `LiveInventory` per assume-role profile.
//! - [`pricing::fetch_pricing_overlay`] queries the AWS Pricing API for exact on-demand
//!   prices of the instance types seen in an inventory.
//!
//! Every call made here is a `Describe*`, `List*` or `Get*` operation; see the README for
//! the minimal IAM policy. Pagination is handled with the SDK paginators.

mod convert;
mod inventory;
pub mod pricing;

use aws_config::retry::RetryConfig;
use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_smithy_types::error::display::DisplayErrorContext;
use aws_smithy_types::error::metadata::ProvideErrorMetadata;
use cloudsweep_core::inventory::InventoryError;

/// One AWS account reachable through a named profile (or the default credential chain).
#[derive(Debug, Clone)]
pub struct LiveInventory {
    label: String,
    account_id: String,
    config: SdkConfig,
}

impl LiveInventory {
    /// Load credentials for `profile` (assume-role profiles work transparently) and resolve
    /// the account id with `sts:GetCallerIdentity`.
    pub async fn connect(profile: Option<&str>) -> anyhow::Result<Self> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .retry_config(RetryConfig::standard().with_max_attempts(6));
        if let Some(p) = profile {
            loader = loader.profile_name(p);
        }
        let config = loader.load().await;
        let identity = aws_sdk_sts::Client::new(&config)
            .get_caller_identity()
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("sts:GetCallerIdentity: {}", DisplayErrorContext(&e)))?;
        let account_id = identity
            .account()
            .ok_or_else(|| anyhow::anyhow!("sts:GetCallerIdentity returned no account"))?
            .to_owned();
        Ok(Self {
            label: profile.unwrap_or("default").to_owned(),
            account_id,
            config,
        })
    }

    /// The profile's configured region, if any.
    pub fn home_region(&self) -> Option<String> {
        self.config.region().map(|r| r.as_ref().to_owned())
    }

    /// Regions enabled for this account (`ec2:DescribeRegions`).
    pub async fn enabled_regions(&self) -> anyhow::Result<Vec<String>> {
        let home = self.home_region().unwrap_or_else(|| "us-east-1".to_owned());
        let out = self
            .ec2(&home)
            .describe_regions()
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("ec2:DescribeRegions: {}", DisplayErrorContext(&e)))?;
        let mut regions: Vec<String> = out
            .regions()
            .iter()
            .filter_map(|r| r.region_name().map(str::to_owned))
            .collect();
        regions.sort();
        Ok(regions)
    }

    pub(crate) fn regional(&self, region: &str) -> SdkConfig {
        self.config
            .to_builder()
            .region(Region::new(region.to_owned()))
            .build()
    }

    pub(crate) fn ec2(&self, region: &str) -> aws_sdk_ec2::Client {
        aws_sdk_ec2::Client::new(&self.regional(region))
    }
}

/// Map an SDK error to an [`InventoryError`], recognising permission problems.
pub(crate) fn sdk_err<E>(operation: &'static str, err: E) -> InventoryError
where
    E: ProvideErrorMetadata + std::error::Error,
{
    let code = err.code().unwrap_or_default().to_owned();
    let message = err
        .message()
        .map(str::to_owned)
        .unwrap_or_else(|| DisplayErrorContext(&err).to_string());
    if matches!(
        code.as_str(),
        "AccessDenied"
            | "AccessDeniedException"
            | "UnauthorizedOperation"
            | "UnauthorizedException"
            | "AuthorizationError"
            | "OptInRequired"
    ) {
        InventoryError::AccessDenied { operation, message }
    } else {
        InventoryError::Api {
            operation,
            message: if code.is_empty() {
                message
            } else {
                format!("{code}: {message}")
            },
        }
    }
}
