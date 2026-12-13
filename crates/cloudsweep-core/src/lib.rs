//! cloudsweep core: find AWS waste, estimate savings, explain bill spikes, and write a
//! reviewable remediation plan.
//!
//! Pipeline:
//!
//! ```text
//! AwsInventory (live SDK | fixture) --collect--> Inventory
//!     --Scanner (Detector plugins + PricingProvider + Config)--> ScanReport
//!     --render--> table | JSON | Markdown | CSV
//!     --plan--> remediation.sh (dry-run) + remediation-iac.md
//! ```
//!
//! Nothing in this crate talks to AWS; the live implementation of [`inventory::AwsInventory`]
//! lives in `cloudsweep-aws`.

pub mod config;
pub mod detectors;
pub mod engine;
pub mod finding;
pub mod hints;
pub mod iac;
pub mod inventory;
pub mod model;
pub mod plan;
pub mod pricing;
pub mod render;
pub mod spike;
pub mod usage;

pub use config::Config;
pub use engine::{ScanReport, Scanner};
pub use finding::{Confidence, Finding, Risk};
pub use inventory::{AwsInventory, CollectOptions, collect};
pub use model::Inventory;
pub use pricing::{PriceTable, PricingProvider};
