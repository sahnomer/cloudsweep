//! Report renderers: terminal table, JSON, Markdown, CSV.

mod csv_out;
mod markdown;
mod table;

use std::fmt;
use std::str::FromStr;

use crate::engine::ScanReport;
use crate::finding::{Finding, ResourceKind};

pub use markdown::render_markdown;
pub use table::{render_spike_table, render_table};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Table,
    Json,
    Markdown,
    Csv,
}

impl FromStr for Format {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "table" | "text" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "csv" => Ok(Self::Csv),
            other => Err(format!(
                "unknown format {other:?} (expected table, json, markdown, csv)"
            )),
        }
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Markdown => "markdown",
            Self::Csv => "csv",
        })
    }
}

/// Render a full scan report.
pub fn render(report: &ScanReport, format: Format) -> anyhow::Result<String> {
    Ok(match format {
        Format::Table => render_table(report),
        Format::Json => serde_json::to_string_pretty(report)? + "\n",
        Format::Markdown => render_markdown(report),
        Format::Csv => csv_out::render_csv(report)?,
    })
}

/// Short, human-friendly resource label (LB name instead of the full ARN).
pub fn display_resource(f: &Finding) -> String {
    match f.resource.kind {
        ResourceKind::LoadBalancer | ResourceKind::ElasticIp => f
            .resource
            .name
            .clone()
            .unwrap_or_else(|| f.resource.id.clone()),
        _ => f.resource.id.clone(),
    }
}

/// Savings cell: `?` for findings that could not be priced.
pub(crate) fn savings_label(f: &Finding) -> String {
    if f.unquantified {
        "?".to_owned()
    } else {
        crate::finding::fmt_usd(f.monthly_savings)
    }
}

/// Short "linked finding" label for a spike driver.
pub(crate) fn driver_link_label(d: &crate::spike::SpikeDriver) -> String {
    use crate::spike::Attribution as A;
    let first = d.linked_findings.first();
    match (d.attribution, first) {
        (A::NoDetector, _) => "- (unexplained: no detector)".to_owned(),
        (A::NoWasteFound, _) | (_, None) => "- (no waste found)".to_owned(),
        (A::Predates, Some(l)) => format!("(predates) {}: {}", l.detector, l.resource_label),
        (A::Partial, Some(l)) => format!(
            "(partial {}) {}: {}",
            crate::finding::fmt_usd(d.explained_amount.round()).trim_end_matches(".00"),
            l.detector,
            l.resource_label
        ),
        (A::Explained, Some(l)) => format!("{}: {}", l.detector, l.resource_label),
    }
}

pub(crate) fn iac_label(f: &Finding) -> String {
    f.iac
        .as_ref()
        .map(|i| i.tool.label().to_owned())
        .unwrap_or_else(|| "-".to_owned())
}
