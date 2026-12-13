use std::fmt::Write as _;

use comfy_table::presets::UTF8_FULL_CONDENSED;
use comfy_table::{Cell, CellAlignment, ContentArrangement, Table};

use super::{display_resource, driver_link_label, iac_label, savings_label};
use crate::engine::ScanReport;
use crate::finding::{fmt_delta, fmt_usd};
use crate::spike::SpikeReport;

fn new_table(header: &[&str]) -> Table {
    let mut t = Table::new();
    t.load_preset(UTF8_FULL_CONDENSED)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_width(180)
        .set_header(header.iter().copied().map(Cell::new));
    t
}

/// Terminal report: findings sorted by savings, then the bill-spike explanation.
pub fn render_table(r: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "cloudsweep {}: {} resources in account(s) {} / region(s) {}",
        r.version,
        r.resources_scanned,
        r.accounts.join(", "),
        r.regions.join(", ")
    );
    let _ = writeln!(
        out,
        "Prices: {} v{}{}{}\n",
        r.pricing.name,
        r.pricing.version,
        r.pricing
            .as_of
            .map(|d| format!(" as of {d}"))
            .unwrap_or_default(),
        if r.pricing.approximate {
            " (APPROXIMATE)"
        } else {
            ""
        }
    );

    if r.findings.is_empty() {
        out.push_str("No waste found above the reporting threshold.\n");
    } else {
        let mut t = new_table(&[
            "#",
            "Savings/mo",
            "Detector",
            "Resource",
            "Region",
            "Conf.",
            "Risk",
            "IaC",
            "Finding",
        ]);
        for (i, f) in r.findings.iter().enumerate() {
            t.add_row(vec![
                Cell::new(i + 1),
                Cell::new(savings_label(f)).set_alignment(CellAlignment::Right),
                Cell::new(&f.detector),
                Cell::new(display_resource(f)),
                Cell::new(&f.resource.region),
                Cell::new(f.confidence),
                Cell::new(f.risk),
                Cell::new(iac_label(f)),
                Cell::new(&f.title),
            ]);
        }
        let _ = writeln!(out, "{t}");
        let _ = writeln!(
            out,
            "Estimated savings: {}/mo across {} finding(s) (best option per resource)",
            fmt_usd(r.summary.total_monthly_savings),
            r.summary.findings
        );
    }
    if r.summary.below_threshold > 0 {
        let _ = writeln!(
            out,
            "{} finding(s) below the minimum savings threshold hidden",
            r.summary.below_threshold
        );
    }
    if !r.suppressed.is_empty() {
        let _ = writeln!(
            out,
            "{} finding(s) suppressed by ignore rules",
            r.suppressed.len()
        );
    }
    if let Some(spike) = &r.spike {
        out.push('\n');
        out.push_str(&render_spike_table(spike));
    }
    if !r.warnings.is_empty() {
        let _ = writeln!(out, "\nWarnings:");
        for w in &r.warnings {
            let _ = writeln!(out, "  - {w}");
        }
    }
    out
}

/// The bill-spike section on its own (`cloudsweep spike`).
pub fn render_spike_table(s: &SpikeReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}{}",
        s.headline(),
        if s.normalized {
            " (30-day run rate)"
        } else {
            ""
        }
    );
    let mut t = new_table(&[
        "#",
        "Delta",
        "Usage type",
        "Category",
        "Region",
        "Before",
        "After",
        "Linked finding",
    ]);
    for d in &s.drivers {
        t.add_row(vec![
            Cell::new(d.rank),
            Cell::new(fmt_delta(d.delta)).set_alignment(CellAlignment::Right),
            Cell::new(&d.usage_type),
            Cell::new(d.family.label()),
            Cell::new(d.region.as_deref().unwrap_or("-")),
            Cell::new(fmt_usd(d.baseline)).set_alignment(CellAlignment::Right),
            Cell::new(fmt_usd(d.current)).set_alignment(CellAlignment::Right),
            Cell::new(driver_link_label(d)),
        ]);
    }
    let _ = writeln!(out, "{t}");
    for d in &s.drivers {
        let _ = writeln!(out, "  {}. {}", d.rank, d.explanation);
    }
    let hints: Vec<_> = s
        .drivers
        .iter()
        .filter_map(|d| d.hint.as_ref().map(|h| (d, h)))
        .collect();
    if !hints.is_empty() {
        let _ = writeln!(out, "Where to look (drivers no finding explains):");
        for (d, h) in hints {
            let _ = writeln!(out, "  {}. {}: {h}", d.rank, d.usage_type);
        }
    }
    out
}
