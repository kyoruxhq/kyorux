mod case;
mod dns;
mod echo;
mod engine;
mod grpc;
mod matching;
mod oidc;
mod stream;
mod tls_fixture;
mod wire;

use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
    fs,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use hyper::http::uri::Authority;

use crate::{
    case::Case,
    echo::Echo,
    engine::{Endpoint, Engine, Options},
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Compare gateway behavior against corpus expectations.
    Run(Run),
}

#[derive(Args)]
struct Run {
    /// Select engines in execution order.
    #[arg(long, value_delimiter = ',', default_value = "kyorux,rust")]
    engines: Vec<Engine>,
    /// Use a running engine for this name (repeatable).
    #[arg(long, value_name = "NAME=HTTP_URL")]
    engine_url: Vec<Endpoint>,
    #[arg(long, default_value = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2")]
    kyorux_image: String,
    #[arg(long, default_value = "target/debug/kyorux")]
    rust_bin: PathBuf,
    /// Kong `headers` setting for both engines. The request id header lets
    /// cases correlate it with error bodies.
    #[arg(long, default_value = "x-kong-request-id")]
    headers: String,
    /// Bind the echo to this port, or use 0 for an ephemeral port.
    #[arg(long, default_value_t = 0)]
    echo_port: u16,
    /// Override ECHO_HOST in managed engine configs.
    #[arg(long)]
    echo_host: Option<String>,
    #[arg(long, default_value = "compat/cases")]
    cases: PathBuf,
    #[arg(long)]
    junit: Option<PathBuf>,
}

enum Outcome {
    Pass,
    Fail(String),
    Skip(String),
    Unavailable(String),
}

impl Outcome {
    fn label(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail(_) => "fail",
            Self::Skip(_) => "skipped",
            Self::Unavailable(_) => "engine unavailable",
        }
    }

    fn detail(&self) -> &str {
        match self {
            Self::Pass => "",
            Self::Fail(detail) | Self::Skip(detail) | Self::Unavailable(detail) => detail,
        }
    }
}

struct Report<'a> {
    engine: Engine,
    case: &'a Case,
    outcome: Outcome,
}

impl Report<'_> {
    fn blocks_run(&self) -> bool {
        self.case.mandatory && matches!(self.outcome, Outcome::Fail(_) | Outcome::Unavailable(_))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<ExitCode> {
    let Command::Run(args) = Cli::parse().command;
    run(args).await
}

async fn run(args: Run) -> Result<ExitCode> {
    let cases = case::load_all(&args.cases)?;
    let engines: HashSet<_> = args.engines.iter().copied().collect();
    ensure!(
        engines.len() == args.engines.len(),
        "duplicate engine in --engines"
    );
    let mut endpoints = HashMap::new();
    for endpoint in args.engine_url {
        ensure!(
            engines.contains(&endpoint.engine),
            "--engine-url names unselected engine {}",
            endpoint.engine.name()
        );
        ensure!(
            endpoints
                .insert(endpoint.engine, endpoint.address)
                .is_none(),
            "duplicate --engine-url for {}",
            endpoint.engine.name()
        );
    }

    let options = Options {
        image: args.kyorux_image,
        headers: args.headers,
        rust_bin: args.rust_bin,
        echo_host: args.echo_host,
    };
    let echo = Echo::start(args.echo_port).await?;
    println!("Echo listening on 0.0.0.0:{}", echo.port);
    let mut reports = Vec::new();
    for engine in args.engines {
        let endpoint = endpoints.get(&engine);
        let mut availability = None;
        for case in &cases {
            let missing: Vec<_> = case
                .requires
                .iter()
                .filter(|capability| !engine.supports(capability))
                .map(String::as_str)
                .collect();
            let outcome = if !missing.is_empty() {
                Outcome::Skip(format!("missing capabilities: {}", missing.join(", ")))
            } else if let Some(address) = endpoint {
                if case.stream.is_some()
                    || case.config_error.is_some()
                    || case.steps.iter().any(|s| s.proxy)
                {
                    Outcome::Fail(
                        "stream, mixed listener and configuration rejection cases require managed engines".into(),
                    )
                } else {
                    evaluate(case, address, None, &echo, None, None).await
                }
            } else {
                if availability.is_none() {
                    availability = Some(options.check(engine).await);
                }
                match &availability {
                    Some(Err(error)) => Outcome::Unavailable(format!("{error:#}")),
                    _ => {
                        managed(
                            case,
                            engine,
                            &options,
                            &echo,
                            engines.len() == 2 && endpoints.is_empty(),
                        )
                        .await
                    }
                }
            };
            println!(
                "[{}] {} {} ({})",
                outcome.label(),
                engine.name(),
                case.id,
                case.description
            );
            for line in outcome.detail().lines() {
                println!("  {line}");
            }
            reports.push(Report {
                engine,
                case,
                outcome,
            });
        }
    }
    let counts = counts(&reports);
    println!(
        "{} pass, {} fail, {} skipped, {} engine unavailable",
        counts[0], counts[1], counts[2], counts[3]
    );
    if let Some(path) = args.junit {
        fs::write(&path, junit(&reports))
            .with_context(|| format!("writing JUnit report {}", path.display()))?;
    }
    Ok(if reports.iter().any(Report::blocks_run) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

async fn managed(
    case: &Case,
    engine: Engine,
    options: &Options,
    echo: &Echo,
    mixed: bool,
) -> Outcome {
    if case.stream.is_some() {
        return match stream::run(case, engine, options, echo.port).await {
            Ok(()) => Outcome::Pass,
            Err(error) => Outcome::Fail(format!("{error:#}")),
        };
    }
    if let Some(expected) = &case.config_error {
        return match options.start(engine, case, echo.port).await {
            Ok(mut instance) => {
                let _ = instance.stop().await;
                Outcome::Fail("engine started with invalid configuration".into())
            }
            Err(error) => {
                let diagnostic = format!("{error:#}");
                if expected
                    .iter()
                    .all(|fragment| diagnostic.contains(fragment))
                {
                    Outcome::Pass
                } else {
                    Outcome::Fail(format!(
                        "expected startup errors {expected:?}; got {diagnostic}"
                    ))
                }
            }
        };
    }
    let mut tls_case = case.clone();
    let tls_echo = if let Some(tls) = &case.upstream_tls {
        match tls_fixture::start(&mut tls_case.config, tls.require_client_certificate).await {
            Ok(echo) => Some(echo),
            Err(error) => return Outcome::Fail(format!("starting TLS fixture: {error:#}")),
        }
    } else {
        None
    };
    let case = if tls_echo.is_some() { &tls_case } else { case };
    let mut rendered;
    let grpc_echo = match &case.grpc {
        Some(config) => match Echo::grpc(config.upstream_tls).await {
            Ok(echo) => Some(echo),
            Err(error) => return Outcome::Fail(format!("starting gRPC fixture: {error:#}")),
        },
        None => None,
    };
    let echo = tls_echo.as_ref().or(grpc_echo.as_ref()).unwrap_or(echo);
    let mut mock = None;
    let case = if case.requires.iter().any(|r| r == "kyorux-oidc")
        || case.config.to_string().contains("${OIDC_PROVIDER}")
    {
        rendered = case.clone();
        mock = match oidc::Mock::start(&mut rendered, options.host(engine)).await {
            Ok(mock) => Some(mock),
            Err(error) => return Outcome::Fail(format!("starting mock provider: {error:#}")),
        };
        &rendered
    } else {
        case
    };
    let mut instance = match options.start(engine, case, echo.port).await {
        Ok(instance) => instance,
        Err(error) => return Outcome::Fail(format!("starting engine: {error:#}")),
    };
    let mut peer = if mixed
        && case
            .steps
            .iter()
            .any(|s| s.browser.as_ref().is_some_and(|b| b.cross_check))
    {
        let other = match engine {
            Engine::Rust => Engine::Kyorux,
            Engine::Kyorux => Engine::Rust,
        };
        match options.start(other, case, echo.port).await {
            Ok(peer) => Some(peer),
            Err(e) => return Outcome::Fail(format!("starting peer engine: {e:#}")),
        }
    } else {
        None
    };
    let mut outcome = evaluate(
        case,
        &instance.address,
        instance.proxy.as_ref(),
        echo,
        mock.as_ref(),
        peer.as_ref().map(|p| &p.address),
    )
    .await;
    if matches!(outcome, Outcome::Pass)
        && let Err(error) = instance.check_access_log(case.access_log.as_ref()).await
    {
        outcome = Outcome::Fail(format!("{error:#}"));
    }
    if let Some(p) = &mut peer
        && let Err(e) = p.stop().await
    {
        return Outcome::Fail(format!("stopping peer engine: {e:#}"));
    }
    if let Err(error) = instance.stop().await {
        return Outcome::Fail(
            format!("{}\nstopping engine: {error:#}", outcome.detail())
                .trim()
                .to_owned(),
        );
    }
    outcome
}

async fn evaluate(
    case: &Case,
    address: &Authority,
    proxy: Option<&Authority>,
    echo: &Echo,
    mock: Option<&oidc::Mock>,
    peer: Option<&Authority>,
) -> Outcome {
    let mut browser = oidc::Browser::default();
    let mut failures = Vec::new();
    let mut cache_key: Option<String> = None;
    echo.take();
    for (index, step) in case.steps.iter().enumerate() {
        if index > 0 && case.step_interval_ms > 0 {
            tokio::time::sleep(Duration::from_millis(case.step_interval_ms)).await;
        }
        let context = format!(
            "step {} ({} {})",
            index + 1,
            step.request.method,
            step.request.target
        );
        let mut request = match browser.request(step) {
            Ok(req) => req,
            Err(e) => return Outcome::Fail(format!("{context}: {e:#}")),
        };
        if request.target.contains("${X_CACHE_KEY}") {
            let Some(key) = &cache_key else {
                return Outcome::Fail(format!("{context}: missing proxy X-Cache-Key"));
            };
            request.target = request.target.replace("${X_CACHE_KEY}", key);
        }
        let address = if step.proxy {
            proxy.expect("managed proxy listener")
        } else {
            address
        };
        let sent = match (mock, &step.browser) {
            (Some(mock), Some(opts)) => mock.send_step(opts, address, peer, &request).await,
            _ if let Some(protocol) = case.grpc.as_ref().map(|config| config.downstream)
                && protocol != case::Downstream::Http1 =>
            {
                grpc::send(address, &request, protocol == case::Downstream::H2)
                    .await
                    .map(|response| (response, None))
            }
            _ => wire::send(address, &request)
                .await
                .map(|response| (response, None)),
        };
        let (response, concurrent) = match sent {
            Ok(response) => response,
            Err(error) => {
                failures.push(format!("{context}: {error:#}"));
                break;
            }
        };
        if step.proxy {
            cache_key = wire::header_values(&response.headers, "x-cache-key")
                .next()
                .filter(|key| key.len() == 64 && key.iter().all(u8::is_ascii_hexdigit))
                .and_then(|key| std::str::from_utf8(key).ok())
                .map(str::to_owned);
        }
        let mut expected = std::borrow::Cow::Borrowed(&step.expect);
        if let Some(json) = &step.expect.response.json
            && json["headers"]["X-Cache-Key"] == "${X_CACHE_KEY}"
            && let Some(key) = &cache_key
        {
            expected.to_mut().response.json.as_mut().unwrap()["headers"]["X-Cache-Key"] =
                key.as_str().into();
        }
        if step.expect.upstream.headers.equals.values().any(|values| {
            values
                .as_slice()
                .iter()
                .any(|value| value.contains("${ECHO_PORT}"))
        }) {
            for values in expected.to_mut().upstream.headers.equals.values_mut() {
                let values = match values {
                    case::Values::One(value) => std::slice::from_mut(value),
                    case::Values::Multiple(values) => values.as_mut_slice(),
                };
                for value in values {
                    *value = value.replace("${ECHO_PORT}", &echo.port.to_string());
                }
            }
        }
        let mut observed = echo.take();
        if let Some(other) = concurrent {
            let extra = observed.split_off(observed.len().min(step.expect.upstream.count));
            if !matching::compare(&expected, &other, &extra, &case.normalize).is_empty() {
                failures.push(format!(
                    "{context}: concurrent response or upstream mismatch, status {}",
                    other.status
                ));
            }
        }
        let diff = matching::compare(&expected, &response, &observed, &case.normalize);
        if let Err(e) = browser.receive(step, &response, mock) {
            failures.push(format!("{context}: {e:#}"));
        }
        if let Some(peer) = peer
            && step
                .browser
                .as_ref()
                .is_some_and(|b| b.cross_check && b.during_refresh.is_none())
        {
            match wire::send(peer, &request).await {
                Ok(res) => {
                    let diff = matching::compare(&step.expect, &res, &echo.take(), &case.normalize);
                    if !diff.is_empty() {
                        failures.push(format!(
                            "{context}: peer rejected session or mapped it differently"
                        ));
                    }
                }
                Err(e) => failures.push(format!("{context}: peer engine: {e:#}")),
            }
        }
        if !diff.is_empty() && step.browser.is_some() {
            failures.push(format!(
                "{context}: expected status {}, got {}, {} response/upstream differences",
                step.expect.response.status,
                response.status,
                diff.len()
            ));
        } else if !diff.is_empty() {
            failures.push(format!("{context}:\n  {}", diff.join("\n  ")));
        }
    }
    if failures.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(failures.join("\n"))
    }
}

fn counts(reports: &[Report<'_>]) -> [usize; 4] {
    let mut counts = [0; 4];
    for report in reports {
        counts[match report.outcome {
            Outcome::Pass => 0,
            Outcome::Fail(_) => 1,
            Outcome::Skip(_) => 2,
            Outcome::Unavailable(_) => 3,
        }] += 1;
    }
    counts
}

fn junit(reports: &[Report<'_>]) -> String {
    let [_, failures, skipped, unavailable] = counts(reports);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"kyorux-compat\" tests=\"{}\" failures=\"{failures}\" errors=\"0\" skipped=\"{}\">\n",
        reports.len(),
        skipped + unavailable
    );
    for report in reports {
        let case = report.case;
        writeln!(
            xml,
            "  <testcase classname=\"{}\" name=\"{}\">",
            report.engine.name(),
            xml_escape(&case.id)
        )
        .unwrap();
        let detail = xml_escape(report.outcome.detail());
        match report.outcome {
            Outcome::Pass => {}
            Outcome::Fail(_) => writeln!(
                xml,
                "    <failure message=\"case failed\">{detail}</failure>"
            )
            .unwrap(),
            Outcome::Skip(_) | Outcome::Unavailable(_) => writeln!(
                xml,
                "    <skipped message=\"{}\">{detail}</skipped>",
                report.outcome.label()
            )
            .unwrap(),
        }
        writeln!(
            xml,
            "    <system-out>{}</system-out>",
            xml_escape(&format!(
                "{}\n{}: {}",
                case.description, case.source.path, case.source.scenario
            ))
        )
        .unwrap();
        xml.push_str("  </testcase>\n");
    }
    xml.push_str("</testsuite>\n");
    xml
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::new();
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t'
            | '\n'
            | '\r'
            | '\u{20}'..='\u{d7ff}'
            | '\u{e000}'..='\u{fffd}'
            | '\u{10000}'..='\u{10ffff}' => escaped.push(ch),
            _ => escaped.push('\u{fffd}'),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escapes_http_diffs() {
        assert_eq!(xml_escape("<&> \"'\0"), "&lt;&amp;&gt; &quot;&apos;�");
    }

    #[test]
    fn unavailable_engine_fails_a_mandatory_case_and_is_reported_in_junit() {
        let fixture = include_str!("../../../compat/cases/router/strip-path.yaml");
        for mandatory in [true, false] {
            let mut case: Case = serde_norway::from_str(fixture).unwrap();
            case.mandatory = mandatory;
            let report = Report {
                engine: Engine::Rust,
                case: &case,
                outcome: Outcome::Unavailable("missing binary".into()),
            };
            assert_eq!(report.blocks_run(), mandatory);
            assert!(junit(&[report]).contains("<skipped message=\"engine unavailable\">"));
        }
    }
}
