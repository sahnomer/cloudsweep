use crate::engine::ScanReport;

/// One row per finding, for spreadsheets and BI tools.
pub fn render_csv(r: &ScanReport) -> anyhow::Result<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    w.write_record([
        "rank",
        "finding_id",
        "detector",
        "resource_kind",
        "resource_id",
        "resource_name",
        "account_id",
        "region",
        "monthly_cost_usd",
        "monthly_savings_usd",
        "confidence",
        "risk",
        "iac",
        "title",
        "remediation",
    ])?;
    for (i, f) in r.findings.iter().enumerate() {
        w.write_record([
            (i + 1).to_string(),
            f.id.clone(),
            f.detector.clone(),
            format!("{:?}", f.resource.kind),
            f.resource.id.clone(),
            f.resource.name.clone().unwrap_or_default(),
            f.resource.account_id.clone(),
            f.resource.region.clone(),
            format!("{:.2}", f.monthly_cost),
            format!("{:.2}", f.monthly_savings),
            f.confidence.to_string(),
            f.risk.to_string(),
            f.iac
                .as_ref()
                .map(|i| i.tool.label().to_owned())
                .unwrap_or_default(),
            f.title.clone(),
            f.remediation.summary.clone(),
        ])?;
    }
    Ok(String::from_utf8(w.into_inner()?)?)
}
