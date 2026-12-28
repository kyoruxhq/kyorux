mod harvest;
mod oracle;
mod report;
mod validation;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};
use clap::Parser;

#[derive(Parser)]
#[command(about = "Measure native Rust compatibility with Kong declarative configs")]
struct Args {
    /// Read-only checkout or snapshot of kyorux-gateway.
    #[arg(long)]
    kong_src: PathBuf,
    /// Optional directory containing additional YAML or JSON configs.
    #[arg(long)]
    extra_dir: Option<PathBuf>,
    /// Source SHA for an exported snapshot without Git metadata.
    #[arg(long)]
    reference_sha: Option<String>,
    /// Locally available oracle image. The tool does not pull images.
    #[arg(long, default_value = oracle::DEFAULT_IMAGE)]
    oracle_image: String,
    /// Skip the Docker oracle.
    #[arg(long)]
    no_oracle: bool,
    /// Destination for the complete Markdown report.
    #[arg(long, default_value = "docs/compatibility-coverage.md")]
    output: PathBuf,
    /// Print the summary without writing a report.
    #[arg(long)]
    summary_only: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let reference = args.reference_sha.or_else(|| git_sha(&args.kong_src));
    let harvest = harvest::collect(&args.kong_src, args.extra_dir.as_deref())?;
    let (flavors, validations): (Vec<_>, Vec<_>) = harvest
        .documents
        .iter()
        .map(|document| {
            let root = document.yaml();
            let flavor = validation::infer_flavor(&root);
            (flavor, validation::check(document, &root, flavor))
        })
        .unzip();
    let image = (!args.no_oracle).then_some(args.oracle_image.as_str());
    let oracle = oracle::check(&harvest.documents, &flavors, image);
    let report = report::render(
        &harvest,
        &validations,
        &flavors,
        &oracle,
        reference.as_deref(),
        image,
    );
    print!("{}", report.summary);
    if !args.summary_only {
        fs::write(&args.output, report.markdown)
            .with_context(|| format!("writing {}", args.output.display()))?;
        println!("\nFull report written to {}", args.output.display());
    }
    Ok(())
}

fn git_sha(path: &Path) -> Option<String> {
    if !path.join(".git").exists() {
        return None;
    }
    let output = Command::new("git")
        .current_dir(path)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
