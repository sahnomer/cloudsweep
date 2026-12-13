use std::fmt::Write as _;

use super::{display_resource, iac_label};
use crate::engine::ScanReport;
use crate::finding::{fmt_delta, fmt_usd};

/// Escape `|` so free text does not break Markdown tables.
fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// A shareable Markdown report (PR comment, wiki page, FinOps review).
pub fn render_markdown(r: &ScanReport) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# cloudsweep report\n");
    let _ = writeln!(
        o,
        "_Generated {} by cloudsweep {} · accounts: {} · regions: {} · {} resources scanned_\n",
        r.generated_at.format("%Y-%m-%d %H:%M UTC"),
        r.version,
        r.accounts.join(", "),
        r.regions.join(", "),
        r.resources_scanned
    );
    let _ = writeln!(
        o,
        "> Prices: {} v{}{}. {}\n",
        r.pricing.name,
        r.pricing.version,
        r.pricing
            .as_of
            .map(|d| format!(" (as of {d})"))
            .unwrap_or_default(),
        r.pricing.disclaimer
    );

    let _ = writeln!(o, "## Summary\n");
    let _ = writeln!(
        o,
        "**Estimated savings: {}/month** across {} finding(s).\n",
        fmt_usd(r.summary.total_monthly_savings),
        r.summary.findings
    );
    if !r.summary.by_detector.is_empty() {
        let _ = writeln!(o, "| Detector | Findings | Savings/mo |\n|---|---:|---:|");
        for d in &r.summary.by_detector {
            let _ = writeln!(
                o,
                "| `{}` | {} | {} |",
                d.detector,
                d.findings,
                fmt_usd(d.monthly_savings)
            );
        }
        o.push('\n');
    }

    if let Some(s) = &r.spike {
        let _ = writeln!(o, "## Bill spike\n");
        let _ = writeln!(
            o,
            "{}{}\n",
            s.headline(),
            if s.normalized {
                " (30-day run rate)"
            } else {
                ""
            }
        );
        let _ = writeln!(
            o,
            "| # | Delta | Usage type | Region | Before | After | Explanation |\n|---:|---:|---|---|---:|---:|---|"
        );
        for d in &s.drivers {
            let _ = writeln!(
                o,
                "| {} | {} | `{}` | {} | {} | {} | {} |",
                d.rank,
                fmt_delta(d.delta),
                d.usage_type,
                d.region.as_deref().unwrap_or("-"),
                fmt_usd(d.baseline),
                fmt_usd(d.current),
                cell(&d.explanation)
            );
        }
        o.push('\n');
        let hints: Vec<_> = s
            .drivers
            .iter()
            .filter_map(|d| d.hint.as_ref().map(|h| (d, h)))
            .collect();
        if !hints.is_empty() {
            let _ = writeln!(o, "Where to look for drivers no finding explains:\n");
            for (d, h) in hints {
                let _ = writeln!(o, "- `{}`: {}", d.usage_type, cell(h));
            }
            o.push('\n');
        }
    }

    let _ = writeln!(o, "## Findings\n");
    if r.findings.is_empty() {
        let _ = writeln!(o, "No waste found above the reporting threshold.\n");
    } else {
        let _ = writeln!(
            o,
            "| # | Savings/mo | Detector | Resource | Region | Confidence | Risk | IaC |\n|---:|---:|---|---|---|---|---|---|"
        );
        for (i, f) in r.findings.iter().enumerate() {
            let _ = writeln!(
                o,
                "| {} | {} | `{}` | `{}` | {} | {} | {} | {} |",
                i + 1,
                super::savings_label(f),
                f.detector,
                cell(&display_resource(f)),
                f.resource.region,
                f.confidence,
                f.risk,
                iac_label(f)
            );
        }
        o.push('\n');
        for (i, f) in r.findings.iter().enumerate() {
            let _ = writeln!(o, "### {}. {}\n", i + 1, cell(&f.title));
            let _ = writeln!(
                o,
                "- **Resource:** {} `{}` (account {}, {})",
                f.resource.kind.label(),
                f.resource.id,
                f.resource.account_id,
                f.resource.region
            );
            let _ = writeln!(o, "- **Why:** {}", f.explanation);
            let _ = writeln!(
                o,
                "- **Cost:** {}/mo today, saves ~{}/mo · confidence **{}** · risk **{}**",
                fmt_usd(f.monthly_cost),
                fmt_usd(f.monthly_savings),
                f.confidence,
                f.risk
            );
            if let Some(iac) = &f.iac {
                let _ = writeln!(
                    o,
                    "- **Managed by {}** (tag `{}`{}): change it in code, not with the CLI.",
                    iac.tool.label(),
                    iac.evidence_tag,
                    iac.owner
                        .as_deref()
                        .map(|w| format!(", owner `{w}`"))
                        .unwrap_or_default()
                );
            }
            let _ = writeln!(o, "- **Evidence:**");
            for e in &f.evidence {
                let _ = writeln!(o, "  - {e}");
            }
            let _ = writeln!(o, "- **Remediation:** {}", f.remediation.summary);
            for n in &f.remediation.notes {
                let _ = writeln!(o, "  - Note: {n}");
            }
            o.push('\n');
        }
    }

    if !r.suppressed.is_empty() {
        let _ = writeln!(
            o,
            "## Suppressed\n\n| Finding | Savings/mo | Reason |\n|---|---:|---|"
        );
        for s in &r.suppressed {
            let _ = writeln!(
                o,
                "| `{}` | {} | {} |",
                s.finding_id,
                fmt_usd(s.monthly_savings),
                cell(&s.reason)
            );
        }
        o.push('\n');
    }
    if !r.warnings.is_empty() {
        let _ = writeln!(o, "## Warnings\n");
        for w in &r.warnings {
            let _ = writeln!(o, "- {w}");
        }
    }
    o
}
