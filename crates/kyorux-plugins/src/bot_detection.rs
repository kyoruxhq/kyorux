use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use http::{StatusCode, header};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkResult, PluginFactory, PluginInstance,
    PluginScope, schema::ConfigReader,
};
use regex::bytes::{RegexBuilder, RegexSet, RegexSetBuilder};
use serde_json::Value;

mod rules;

static BOTS: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSetBuilder::new(rules::BOTS)
        .unicode(false)
        .build()
        .expect("bundled bot-detection patterns")
});

pub struct BotDetectionFactory;

struct BotDetection {
    allow: RegexSet,
    deny: RegexSet,
}

impl PluginFactory for BotDetectionFactory {
    fn name(&self) -> &'static str {
        "bot-detection"
    }

    fn priority(&self) -> i32 {
        2500
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let allow = read_patterns(&mut r, "allow");
        let deny = read_patterns(&mut r, "deny");
        r.finish()?;
        LazyLock::force(&BOTS);
        Ok(Arc::new(BotDetection {
            allow: allow.expect("validated allow patterns"),
            deny: deny.expect("validated deny patterns"),
        }))
    }
}

fn read_patterns(r: &mut ConfigReader<'_>, field: &'static str) -> Option<RegexSet> {
    let patterns = r.string_array(field, Some(&[]), |pattern| {
        if pattern.is_empty() {
            return Err("length must be at least 1".into());
        }
        let invalid = || format!("'{pattern}' is not a valid regex");
        let ast = regex_syntax::ast::parse::Parser::new()
            .parse(pattern)
            .map_err(|_| invalid())?;
        if crate::http_util::has_unsupported_repetition(&ast) {
            return Err(invalid());
        }
        RegexBuilder::new(pattern)
            .unicode(false)
            .build()
            .map(|_| ())
            .map_err(|_| invalid())
    });
    RegexSetBuilder::new(patterns)
        .unicode(false)
        .build()
        .map_err(|error| {
            r.error(field, format!("could not compile regexes: {error}"));
        })
        .ok()
}

#[async_trait]
impl PluginInstance for BotDetection {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let mut agents = ctx.request.headers.get_all(header::USER_AGENT).iter();
        let Some(agent) = agents.next() else {
            return Ok(Flow::Continue);
        };
        if agents.next().is_some() {
            return Ok(Flow::Exit(LocalResponse::error(
                StatusCode::BAD_REQUEST,
                Some("Only one User-Agent header allowed"),
            )));
        }
        let agent = agent.as_bytes().trim_ascii();
        if self.allow.is_match(agent) || !(self.deny.is_match(agent) || BOTS.is_match(agent)) {
            return Ok(Flow::Continue);
        }
        Ok(Flow::Exit(LocalResponse::error(
            StatusCode::FORBIDDEN,
            None,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_bundled_rule_compiles_and_matches_its_user_agent() {
        let agents = [
            "Pingdom.com_bot_version_1.4",
            "facebookexternalhit/1.1",
            "Google/+/web/snippet",
            "Twitterbot/1.0",
            "Boto3/1.2.3",
            "Mozilla/5.0 PTST/42",
            "Mozilla/5.0 /Somebot-2.0",
            "Altresium/1.0",
            "MSIE 10.1a; testing MSIECrawler",
            "Apache-HttpClient/4.5",
            "Googlebot/2.1 (+http://www.google.com/bot.html)",
            "FoundBot/1.0",
            "News Archiver 3.2",
            "VeryCrawlBot",
        ];
        assert_eq!(agents.len(), rules::BOTS.len());
        for (index, agent) in agents.iter().enumerate() {
            assert!(
                BOTS.matches(agent.as_bytes()).matched(index),
                "rule {index}: {agent}"
            );
        }
        for agent in [
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/50.0.2661.102 Safari/537.36",
            "curl/7.43.0",
            "HelloWorld",
            "CUBOT",
        ] {
            assert!(!BOTS.is_match(agent.as_bytes()), "{agent}");
        }
    }
}
