use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;

use anyhow::{Context, Result, anyhow, ensure};
use kyorux_config::RouterFlavor;
use serde_json::{Value, json};

use crate::harvest::Document;

pub const DEFAULT_IMAGE: &str = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Valid,
    Invalid,
    Unverified(&'static str),
}

impl Verdict {
    pub fn label(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Invalid => "Invalid",
            Self::Unverified(reason) => reason,
        }
    }
}

pub struct Oracle {
    pub image_id: Option<String>,
    pub verdicts: Vec<Verdict>,
}

pub fn check(documents: &[Document], flavors: &[RouterFlavor], image: Option<&str>) -> Oracle {
    let mut oracle = Oracle {
        image_id: None,
        verdicts: vec![Verdict::Unverified("Skipped"); documents.len()],
    };
    let Some(image) = image else {
        return oracle;
    };
    let inspect = Command::new("docker")
        .args(["image", "inspect", "--format", "{{.Id}}", image])
        .output();
    match inspect {
        Ok(output) if output.status.success() => {
            oracle.image_id = Some(String::from_utf8_lossy(&output.stdout).trim().to_owned());
        }
        _ => {
            eprintln!(
                "Oracle unavailable. The Docker image {image} could not be inspected locally."
            );
            oracle
                .verdicts
                .fill(Verdict::Unverified("Image unavailable"));
            return oracle;
        }
    }

    for flavor in [
        RouterFlavor::TraditionalCompatible,
        RouterFlavor::Traditional,
        RouterFlavor::Expressions,
    ] {
        let batch: Vec<_> = documents
            .iter()
            .zip(flavors)
            .enumerate()
            .filter_map(|(id, (doc, current))| (*current == flavor).then_some((id, doc)))
            .collect();
        if batch.is_empty() {
            continue;
        }
        let image_id = oracle.image_id.as_deref().unwrap();
        match run_batch(image_id, flavor, &batch) {
            Ok(verdicts) => {
                for (id, verdict) in verdicts {
                    oracle.verdicts[id] = verdict;
                }
            }
            Err(error) => {
                eprintln!(
                    "Oracle batch for {} unavailable. {error:#}",
                    flavor.as_str()
                );
                for (id, _) in batch {
                    oracle.verdicts[id] = Verdict::Unverified("Batch unavailable");
                }
            }
        }
    }
    oracle
}

fn run_batch(
    image_id: &str,
    flavor: RouterFlavor,
    batch: &[(usize, &Document)],
) -> Result<Vec<(usize, Verdict)>> {
    let router = format!("KONG_ROUTER_FLAVOR={}", flavor.as_str());
    let mut child = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--pull",
            "never",
            "--network",
            "none",
            "-i",
            "-e",
            "KONG_DATABASE=off",
            "-e",
            "KONG_ANONYMOUS_REPORTS=off",
            "-e",
            &router,
            "--entrypoint",
            "resty",
            image_id,
            "--shdict",
            "kong 5m",
            "-e",
            include_str!("oracle.lua"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("starting the image")?;
    let mut stdin = child.stdin.take().context("opening input pipe")?;
    let (output, sent) = thread::scope(|scope| {
        let writer = scope.spawn(move || -> Result<()> {
            for (id, doc) in batch {
                let mut input = json!({"id": id, "config": doc.contents});
                if let Some(ext) = doc.format() {
                    input["filename"] = Value::String(format!("config.{ext}"));
                }
                serde_json::to_writer(&mut stdin, &input)?;
                stdin.write_all(b"\n")?;
            }
            Ok(())
        });
        (child.wait_with_output(), writer.join())
    });
    let output = output.context("waiting for the image")?;
    ensure!(
        output.status.success(),
        "Docker exited with {}",
        output.status
    );
    sent.map_err(|_| anyhow!("oracle input writer panicked"))?
        .context("sending configs to the image")?;
    let stdout = std::str::from_utf8(&output.stdout).context("invalid oracle response encoding")?;
    let mut lines = stdout.lines();
    let mut verdicts = Vec::new();
    for (id, _) in batch {
        let line = lines.next().context("missing oracle verdict")?;
        let item: Value =
            serde_json::from_str(line).map_err(|_| anyhow!("invalid oracle response"))?;
        ensure!(
            item["id"].as_u64() == Some(*id as u64),
            "out-of-order oracle verdict"
        );
        let verdict = match item["status"].as_str() {
            Some("valid") => Verdict::Valid,
            Some("invalid") => Verdict::Invalid,
            Some("parser error") => Verdict::Unverified("Parser error"),
            Some("plugin schema unavailable") => Verdict::Unverified("Plugin schema unavailable"),
            _ => return Err(anyhow!("unrecognized oracle verdict")),
        };
        verdicts.push((*id, verdict));
    }
    ensure!(lines.next().is_none(), "unexpected extra oracle output");
    Ok(verdicts)
}
