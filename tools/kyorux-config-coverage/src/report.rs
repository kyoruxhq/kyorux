use std::collections::BTreeMap;
use std::fmt::Write as _;

use kyorux_config::RouterFlavor;

use crate::harvest::Harvest;
use crate::oracle::{Oracle, Verdict};
use crate::validation::Validation;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Native,
    Sidecar,
    Rejected,
    Invalid,
}

impl Outcome {
    fn classify(rust: &Validation, oracle: Verdict) -> Self {
        if oracle == Verdict::Invalid {
            Self::Invalid
        } else if rust.diagnostics.is_empty() {
            Self::Native
        } else if !rust.sidecar.is_empty() {
            Self::Sidecar
        } else {
            Self::Rejected
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Native => "OK native",
            Self::Sidecar => "Needs sidecar",
            Self::Rejected => "Rejected",
            Self::Invalid => "Invalid for Kong",
        }
    }
}

pub struct Report {
    pub summary: String,
    pub markdown: String,
}

pub fn render(
    harvest: &Harvest,
    validations: &[Validation],
    flavors: &[RouterFlavor],
    oracle: &Oracle,
    reference: Option<&str>,
    image: Option<&str>,
) -> Report {
    let count = validations.len();
    let outcomes: Vec<_> = validations
        .iter()
        .zip(&oracle.verdicts)
        .map(|(rust, oracle)| Outcome::classify(rust, *oracle))
        .collect();
    let confirmed = oracle
        .verdicts
        .iter()
        .filter(|&&v| v == Verdict::Valid)
        .count();
    let native_confirmed = outcomes
        .iter()
        .zip(&oracle.verdicts)
        .filter(|&(&outcome, &verdict)| outcome == Outcome::Native && verdict == Verdict::Valid)
        .count();
    let unchecked = oracle
        .verdicts
        .iter()
        .filter(|v| matches!(v, Verdict::Unverified(_)))
        .count();
    let mut summary = format!(
        "Scanned **{count} configs**. Oracle accepted **{confirmed}**, and **{unchecked}** were unverified.\n\n"
    );
    if confirmed > 0 {
        writeln!(
            summary,
            "Native coverage of oracle-valid configs is **{native_confirmed}/{confirmed} ({})**.",
            percent(native_confirmed, confirmed)
        )
        .unwrap();
    } else {
        writeln!(
            summary,
            "Native coverage of oracle-valid configs is unavailable."
        )
        .unwrap();
    }
    let raw_native = validations
        .iter()
        .filter(|v| v.diagnostics.is_empty())
        .count();
    writeln!(
        summary,
        "Rust accepted **{raw_native}/{count} ({})** with native validation.",
        percent(raw_native, count)
    )
    .unwrap();
    summary.push_str("\n| Outcome | Configs | Share of scanned |\n| --- | ---: | ---: |\n");
    for outcome in [
        Outcome::Native,
        Outcome::Sidecar,
        Outcome::Rejected,
        Outcome::Invalid,
    ] {
        let n = outcomes.iter().filter(|&&item| item == outcome).count();
        writeln!(
            summary,
            "| {} | {n} | {} |",
            outcome.label(),
            percent(n, count)
        )
        .unwrap();
    }

    let mut frequencies = BTreeMap::<_, (usize, usize)>::new();
    for (rust, verdict) in validations.iter().zip(&oracle.verdicts) {
        if *verdict == Verdict::Invalid {
            continue;
        }
        for item in &rust.blockers {
            let (confirmed, unverified) = frequencies.entry(item).or_default();
            if *verdict == Verdict::Valid {
                *confirmed += 1;
            } else {
                *unverified += 1;
            }
        }
    }
    let mut ranked: Vec<_> = frequencies.into_iter().collect();
    ranked.sort_by_key(|&(key, (confirmed, unchecked))| {
        (
            std::cmp::Reverse(confirmed),
            std::cmp::Reverse(unchecked),
            key,
        )
    });

    let mut markdown = String::from("# Declarative configuration compatibility coverage\n\n");
    writeln!(
        markdown,
        "Reference source SHA {}.\n",
        code(reference.unwrap_or("unavailable"))
    )
    .unwrap();
    match (image, oracle.image_id.as_ref()) {
        (Some(image), Some(id)) => writeln!(
            markdown,
            "Oracle image {} with image ID {}.\n",
            code(image),
            code(id)
        )
        .unwrap(),
        (Some(image), None) => {
            writeln!(markdown, "Oracle image {} was unavailable.\n", code(image)).unwrap()
        }
        (None, _) => markdown.push_str("Oracle checks were skipped.\n\n"),
    }
    markdown.push_str("<!-- coverage-summary-start -->\n");
    markdown.push_str(&summary);
    markdown.push_str("<!-- coverage-summary-end -->\n");

    markdown.push_str("\n## Ranked blockers\n\n");
    markdown.push_str("Counts are per source config, once per blocker. Ranking uses oracle-valid counts first, then unverified counts. Oracle-invalid documents are excluded. Rust revision validation runs after a successful declarative parse, so parse errors can hide additional plugin or router errors.\n\n");
    markdown.push_str(
        "| Type | Blocker | Oracle valid | Oracle unverified |\n| --- | --- | ---: | ---: |\n",
    );
    for ((kind, item), (confirmed, unverified)) in &ranked {
        writeln!(
            markdown,
            "| {kind} | {} | {confirmed} | {unverified} |",
            code(item)
        )
        .unwrap();
    }
    if ranked
        .iter()
        .any(|((kind, _), (confirmed, _))| *kind == "Vault backend" && *confirmed > 0)
    {
        markdown.push_str(concat!(
            "\n## Vault backend gaps\n\n",
            "The oracle parser accepts references without looking up their secrets. ",
            "A source spec can supply a custom Lua backend through its module path at runtime. ",
            "Rust supports the `env` backend, its named aliases and installed sandboxed Lua vault modules. ",
            "The Lua vault API in `kong/pdk/vault.lua` loads backend modules and their schemas, runs backend initialization, ",
            "and supports secret lookups in phases where the backend can perform I/O. ",
            "These parser-valid configs remain in the coverage totals. ",
            "See [plugin vault references](compatibility.md#plugin-vault-references).\n",
        ));
    }

    markdown.push_str("\n## Inputs and validation\n\n");
    let mut source_counts = BTreeMap::<_, usize>::new();
    for doc in &harvest.documents {
        *source_counts.entry(doc.group).or_default() += 1;
    }
    for (group, count) in source_counts {
        writeln!(markdown, "- {group} contributed {count}.").unwrap();
    }
    markdown.push_str(concat!(
        "- The source scan includes standalone YAML and JSON with a root `_format_version`, ",
        "Lua string literals containing those documents, and Markdown examples in fences or shell heredocs. ",
        "Each occurrence counts separately. All YAML and JSON files in an explicitly supplied extra directory count as candidates.\n",
        "- Rust uses the Kyorux defaults profile and the same config parser and revision builders as `kyorux config check`. ",
        "The two direct `mocksocket` references in the start/stop spec are checked with the installed compatibility fixture, which supplies the reference test's successful and missing secrets without its external HTTP server. Sidecar classification requires a successful delegation-enabled build and lists the plugins that prevented the native build. ",
        "No Rust gateway or sidecar is started. Revision diagnostics use the engine's normalized indices.\n",
        "- Both engines use the inferred router flavor. The oracle uses the local image's DB-less declarative parser with bundled schemas, in one offline container per flavor. ",
        "Route `expression` or `priority` selects `expressions`, and `path_handling: v1` selects `traditional`. ",
        "Other configs use `traditional_compatible`. An oracle schema rejection takes precedence in the outcome column. ",
        "Missing plugin schemas, parser exceptions and Docker failures remain unverified. ",
        "The check measures DB-less schema and Rust build acceptance. Gateway startup, PostgreSQL, hybrid synchronization, and request behavior are outside the measurement.\n",
        "- Lua tables, generated configs and runtime template expansion are outside static extraction. ",
    ));
    writeln!(
        markdown,
        "Excluded {} embedded templates that need runtime values.",
        harvest.skipped.len()
    )
    .unwrap();
    markdown.push_str(concat!(
        "\n## Reproduce\n\n",
        "```sh\n",
        "cargo run --locked -p kyorux-config-coverage -- --kong-src ~/code/kyorux-ref-main\n",
        "```\n\n",
        "Use `--reference-sha` with a source snapshot that has no Git metadata. ",
        "Use `--extra-dir` to include additional configs and `--output` to select a separate report. ",
        "Keep reports from private configs private because Rust diagnostics can include source values. ",
        "`--summary-only` prints the totals to stdout, and `--no-oracle` runs without Docker.\n",
    ));

    markdown.push_str("\n## Per-config results\n\n");
    markdown.push_str("| Source | Result | Oracle | Router flavor | Sidecar plugins / exact Rust diagnostics |\n| --- | --- | --- | --- | --- |\n");
    for (i, doc) in harvest.documents.iter().enumerate() {
        let rust = &validations[i];
        let mut details = rust
            .sidecar
            .iter()
            .chain(&rust.diagnostics)
            .map(|item| code(item))
            .collect::<Vec<_>>()
            .join("<br>");
        if outcomes[i] == Outcome::Invalid && details.is_empty() {
            details = "Rust accepted natively".into();
        }
        writeln!(
            markdown,
            "| {} | {} | {} | {} | {details} |",
            code(&doc.source),
            outcomes[i].label(),
            oracle.verdicts[i].label(),
            flavors[i].as_str()
        )
        .unwrap();
    }
    if !harvest.skipped.is_empty() {
        markdown.push_str("\n## Embedded templates requiring runtime values\n\n");
        for (source, reason) in &harvest.skipped {
            writeln!(markdown, "- {} ({reason})", code(source)).unwrap();
        }
    }
    Report { summary, markdown }
}

fn percent(count: usize, total: usize) -> String {
    format!("{:.1}%", 100.0 * count as f64 / total as f64)
}

fn code(text: &str) -> String {
    format!(
        "<code>{}</code>",
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('|', "&#124;")
            .replace(['\r', '\n'], " ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harvest::Document;

    #[test]
    fn distinguishes_oracle_rejection_from_an_unverified_rust_result() {
        let valid_rust = Validation::default();
        assert_eq!(
            Outcome::classify(&valid_rust, Verdict::Invalid).label(),
            "Invalid for Kong"
        );
        assert_eq!(
            Outcome::classify(&valid_rust, Verdict::Unverified("Skipped")).label(),
            "OK native"
        );
    }

    #[test]
    fn keeps_vault_backend_gaps_in_oracle_valid_totals() {
        let harvest = Harvest {
            documents: vec![Document {
                source: "test".into(),
                contents: "_format_version: '3.0'\nplugins: [{name: session, config: {secret: '{vault://custom/cookie-key}'}}]".into(),
                file: None,
                group: "test",
            }],
            ..Harvest::default()
        };
        let document = &harvest.documents[0];
        let flavor = RouterFlavor::TraditionalCompatible;
        let validation = crate::validation::check(document, &document.yaml(), flavor);
        let oracle = Oracle {
            image_id: None,
            verdicts: vec![Verdict::Valid],
        };
        let report = render(&harvest, &[validation], &[flavor], &oracle, None, None);
        assert!(report.summary.contains("**0/1 (0.0%)**"));
        assert!(report.markdown.contains("## Vault backend gaps"));
        assert!(report.markdown.contains("| Rejected | Valid |"));
    }
}
