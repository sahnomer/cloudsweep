use std::path::PathBuf;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand};
use cloudsweep_core::render::Format;

/// Find AWS waste, explain bill spikes, and write a reviewable remediation plan.
///
/// cloudsweep only reads. It never modifies or deletes anything: `plan` writes a
/// dry-run-by-default script for a human to review.
#[derive(Debug, Parser)]
#[command(name = "cloudsweep", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Config file (thresholds, ignore rules). Defaults to ./cloudsweep.toml if present.
    #[arg(long, global = true, env = "CLOUDSWEEP_CONFIG")]
    pub config: Option<PathBuf>,

    /// More logging (-v info, -vv debug). RUST_LOG overrides.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan for waste and print findings sorted by monthly savings.
    Scan {
        #[command(flatten)]
        source: SourceArgs,
        #[command(flatten)]
        output: OutputArgs,
        /// Exit with status 2 if estimated savings exceed this many USD/month (for CI).
        #[arg(long, value_name = "USD")]
        fail_above: Option<f64>,
    },
    /// Explain which services / usage types drove the bill change between two months.
    Spike {
        #[command(flatten)]
        source: SourceArgs,
        #[command(flatten)]
        output: OutputArgs,
        /// Number of drivers to explain.
        #[arg(long, default_value_t = 5)]
        top: usize,
    },
    /// Write remediation.sh (dry-run by default) and remediation-iac.md.
    Plan {
        #[command(flatten)]
        source: SourceArgs,
        /// Build the plan from a saved `scan --format json` report instead of scanning again.
        #[arg(long, value_name = "REPORT_JSON", conflicts_with_all = ["fixture", "profiles"])]
        report: Option<PathBuf>,
        /// Directory to write the plan files into.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// List the available detectors.
    Detectors,
    /// Show the price table in use (version, date, regions).
    Prices {
        /// Use this price table instead of the embedded one.
        #[arg(long)]
        price_table: Option<PathBuf>,
    },
}

/// Where the inventory comes from.
#[derive(Debug, Args)]
pub struct SourceArgs {
    /// Offline mode: replay an aws.json fixture (real API response shapes).
    #[arg(long, value_name = "AWS_JSON")]
    pub fixture: Option<PathBuf>,

    /// AWS profile to scan; repeat for multiple accounts (assume-role profiles work).
    #[arg(long = "profile", value_name = "NAME", id = "profiles")]
    pub profiles: Vec<String>,

    /// Regions to scan (comma-separated). Defaults to the profile's region.
    #[arg(long, value_delimiter = ',', value_name = "REGION")]
    pub regions: Vec<String>,

    /// Scan every region enabled for the account.
    #[arg(long, conflicts_with = "regions")]
    pub all_regions: bool,

    /// Skip Cost Explorer (it bills ~$0.01 per API request); disables the spike analysis.
    #[arg(long)]
    pub no_cost_explorer: bool,

    /// Fetch exact EC2/RDS prices from the AWS Pricing API (live mode).
    #[arg(long)]
    pub pricing_api: bool,

    /// Use this price table JSON instead of the embedded one.
    #[arg(long, value_name = "PATH")]
    pub price_table: Option<PathBuf>,

    /// Evaluate as of this time (RFC 3339). Defaults to the fixture's capture time or now.
    #[arg(long, value_name = "RFC3339")]
    pub now: Option<DateTime<Utc>>,
}

#[derive(Debug, Args)]
pub struct OutputArgs {
    /// Output format: table, json, markdown, csv.
    #[arg(short, long, default_value = "table")]
    pub format: Format,

    /// Write to a file instead of stdout.
    #[arg(short, long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}
