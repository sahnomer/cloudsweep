//! `cloudsweep` command-line interface.

mod cli;
mod source;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Context as _;
use clap::Parser;
use cloudsweep_core::detectors::DetectorRegistry;
use cloudsweep_core::finding::fmt_usd;
use cloudsweep_core::render::{self, Format};
use cloudsweep_core::{Config, PricingProvider, ScanReport, Scanner, plan};
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Command, OutputArgs, SourceArgs};

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(cli.verbose);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_tracing(verbose: u8) {
    let default = match verbose {
        0 => "warn",
        1 => "info,aws_config=warn",
        _ => "debug,aws_config=info,aws_smithy_runtime=info,hyper=info",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn load_config(path: Option<&Path>) -> anyhow::Result<Config> {
    match path {
        Some(p) => Config::from_path(p),
        None if Path::new("cloudsweep.toml").exists() => {
            Config::from_path(Path::new("cloudsweep.toml"))
        }
        None => Ok(Config::default()),
    }
}

async fn scan(source: &SourceArgs, config: Config) -> anyhow::Result<ScanReport> {
    let (inventory, pricing) = source::load(source, config.thresholds.lookback_days).await?;
    let pricing: &dyn PricingProvider = pricing.as_ref();
    Ok(Scanner::new(config).scan(&inventory, pricing))
}

fn emit(output: &OutputArgs, text: &str) -> anyhow::Result<()> {
    match &output.output {
        Some(path) => {
            std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
            eprintln!("wrote {}", path.display());
        }
        None => std::io::stdout().write_all(text.as_bytes())?,
    }
    Ok(())
}

async fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let config = load_config(cli.config.as_deref())?;
    match cli.command {
        Command::Scan {
            source,
            output,
            fail_above,
        } => {
            let report = scan(&source, config).await?;
            emit(&output, &render::render(&report, output.format)?)?;
            if let Some(limit) = fail_above
                && report.summary.total_monthly_savings > limit
            {
                eprintln!(
                    "estimated savings {}/mo exceed --fail-above {}",
                    fmt_usd(report.summary.total_monthly_savings),
                    fmt_usd(limit)
                );
                return Ok(ExitCode::from(2));
            }
        }
        Command::Spike {
            source,
            output,
            top,
        } => {
            let mut config = config;
            config.report.spike_top_n = top;
            let report = scan(&source, config).await?;
            let Some(spike) = &report.spike else {
                anyhow::bail!(
                    "no Cost Explorer data for two periods (warnings: {})",
                    report.warnings.join("; ")
                );
            };
            let text = match output.format {
                Format::Json => serde_json::to_string_pretty(spike)? + "\n",
                Format::Markdown => render::render_markdown(&ScanReport {
                    findings: Vec::new(),
                    ..report.clone()
                }),
                Format::Table | Format::Csv => render::render_spike_table(spike),
            };
            emit(&output, &text)?;
        }
        Command::Plan {
            source,
            report,
            out_dir,
        } => {
            let report = match report {
                Some(path) => {
                    let text = std::fs::read_to_string(&path)
                        .with_context(|| format!("reading {}", path.display()))?;
                    serde_json::from_str::<ScanReport>(&text).with_context(|| {
                        format!("{} is not a cloudsweep JSON report", path.display())
                    })?
                }
                None => scan(&source, config).await?,
            };
            write_plan(&report, &out_dir)?;
        }
        Command::Detectors => {
            for d in DetectorRegistry::builtin().iter() {
                println!("{:<40} {}", d.id(), d.summary());
            }
        }
        Command::Prices { price_table } => {
            let table = match price_table {
                Some(p) => cloudsweep_core::PriceTable::from_path(&p)?,
                None => cloudsweep_core::PriceTable::embedded(),
            };
            let info = table.info();
            println!("{} v{}", info.name, info.version);
            if let Some(d) = info.as_of {
                println!("as of:   {d}");
            }
            println!(
                "regions: {}",
                table.regions().collect::<Vec<_>>().join(", ")
            );
            println!("note:    {}", info.disclaimer);
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn write_plan(report: &ScanReport, out_dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(out_dir).with_context(|| format!("creating {}", out_dir.display()))?;
    let script: PathBuf = out_dir.join("remediation.sh");
    let notes: PathBuf = out_dir.join("remediation-iac.md");
    std::fs::write(&script, plan::remediation_script(report))
        .with_context(|| format!("writing {}", script.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::write(&notes, plan::iac_notes(report))
        .with_context(|| format!("writing {}", notes.display()))?;
    let iac = report.findings.iter().filter(|f| f.iac.is_some()).count();
    eprintln!(
        "wrote {} ({} finding(s), ~{}/mo) and {} ({iac} IaC-managed)",
        script.display(),
        report.findings.len(),
        fmt_usd(report.summary.total_monthly_savings),
        notes.display()
    );
    eprintln!(
        "review it, then: bash {}  (dry run; DRY_RUN=0 to execute)",
        script.display()
    );
    Ok(())
}
