use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use pcre2::bytes::{Regex as Pcre, RegexBuilder as PcreBuilder};
use regex::bytes::{Regex, RegexBuilder};

use crate::Match;

const POSTFIX: &str = "uri_postfix";
const STRIP_SUFFIX: &str = "(?<uri_postfix>.*)";
const ROUTER_LIMIT: &str = "(*LIMIT_MATCH=100000)";
const STRIP_LIMIT: &str = "(*LIMIT_MATCH=10000)";
const QUANTIFIER_INVALID: i32 = 109;

#[derive(Clone)]
pub(super) enum Matcher {
    Rust(Regex),
    Pcre(Box<Pcre>),
}

impl Matcher {
    pub(super) fn header(values: &[String]) -> Option<Self> {
        let [value] = values else { return None };
        let pattern = value.strip_prefix("~*")?;
        // Kong validates the header values as strings and tries the regex
        // only after literal matching fails. An invalid regex never matches.
        rust_regex(pattern, pattern).map(Self::Rust).or_else(|| {
            pcre_regex(&format!("{ROUTER_LIMIT}{pattern}"))
                .ok()
                .map(|regex| Self::Pcre(Box::new(regex)))
        })
    }

    pub(super) fn is_match(&self, input: &[u8]) -> bool {
        match self {
            Self::Rust(regex) => regex.is_match(input),
            Self::Pcre(regex) => regex.is_match(input).unwrap_or(false),
        }
    }

    pub(super) fn select(&self, path: &str, result: &mut Match) -> Option<()> {
        match self {
            Self::Rust(regex) => {
                let caps = regex.captures(path.as_bytes())?;
                path_captures(
                    path,
                    result,
                    caps.name(POSTFIX).map(|value| value.range()),
                    regex.capture_names(),
                    |index| caps.get(index).map(|value| value.as_bytes()),
                )
            }
            Self::Pcre(regex) => {
                let caps = regex.captures(path.as_bytes()).ok()??;
                path_captures(
                    path,
                    result,
                    caps.name(POSTFIX).map(|value| value.start()..value.end()),
                    regex.capture_names().iter().map(Option::as_deref),
                    |index| caps.get(index).map(|value| value.as_bytes()),
                )
            }
        }
    }
}

pub(super) struct PathRegex {
    pub(super) index: Matcher,
    pub(super) strip: Option<Matcher>,
}

impl PathRegex {
    pub(super) fn new(pattern: &str) -> Result<Self, String> {
        let index = path_index(pattern)?;
        // Kong appends the postfix group to the final alternative, then
        // anchors the entire regex. The strip pattern has its own match limit.
        let strip = format!("{pattern}{STRIP_SUFFIX}");
        let strip = match &index {
            Matcher::Rust(_) => rust_regex(pattern, &format!(r"\A(?:{strip})")).map(Matcher::Rust),
            Matcher::Pcre(_) => anchored_pcre(&strip, STRIP_LIMIT)
                .ok()
                .map(|regex| Matcher::Pcre(Box::new(regex))),
        };
        Ok(Self { index, strip })
    }
}

/// Validate a traditional regex path without its leading `~`.
pub fn validate_traditional_path_regex(pattern: &str) -> Result<(), String> {
    path_index(pattern).map(|_| ())
}

fn path_index(pattern: &str) -> Result<Matcher, String> {
    if let Some(regex) = rust_regex(pattern, &format!(r"\A(?:{pattern})")) {
        return Ok(Matcher::Rust(regex));
    }
    // Report the error from the unmodified pattern, as ngx.re.find does.
    pcre_regex(pattern).map_err(|error| compile_error(pattern, &error))?;
    anchored_pcre(pattern, ROUTER_LIMIT)
        .map(|regex| Matcher::Pcre(Box::new(regex)))
        .map_err(|error| compile_error(pattern, &error))
}

fn anchored_pcre(pattern: &str, limit: &str) -> Result<Pcre, pcre2::Error> {
    // Traditional paths start with '/', so start-of-pattern directives
    // cannot occur in them. Apply the anchor only to the outermost match,
    // leaving recursive subpattern calls free to match at other offsets.
    let compile = |end| pcre_regex(&format!(r"{limit}(?(R)|\A)(?:{pattern}{end})"));
    compile("")
        // A trailing extended-mode comment or open \Q quote can swallow
        // the synthetic closing parenthesis.
        .or_else(|_| compile("\n"))
        .or_else(|_| compile(r"\E"))
}

fn pcre_regex(pattern: &str) -> Result<Pcre, pcre2::Error> {
    PcreBuilder::new().jit_if_available(true).build(pattern)
}

fn compile_error(pattern: &str, error: &pcre2::Error) -> String {
    let detail = error.to_string();
    let message = detail.splitn(3, ": ").nth(2).unwrap_or(&detail);
    let at = error
        .offset()
        .map(|offset| {
            // Some PCRE2 builds point at the final byte of an invalid
            // quantifier. The oracle points just after it. Probe the linked
            // library because the binding reports its header version.
            static POINTS_AT_QUANTIFIER: LazyLock<bool> =
                LazyLock::new(|| Pcre::new("+").err().and_then(|err| err.offset()) == Some(0));
            offset + usize::from(error.code() == QUANTIFIER_INVALID && *POINTS_AT_QUANTIFIER)
        })
        .and_then(|offset| pattern.as_bytes().get(offset..))
        .filter(|tail| !tail.is_empty())
        .map_or_else(String::new, |tail| {
            format!(" at \"{}\"", String::from_utf8_lossy(tail))
        });
    format!(
        "invalid regex: '{pattern}' (PCRE returned: pcre2_compile() failed: {message} in \"{pattern}\"{at})"
    )
}

fn rust_regex(original: &str, pattern: &str) -> Option<Regex> {
    if !shared_syntax(original) {
        return None;
    }
    RegexBuilder::new(pattern).unicode(false).build().ok()
}

// Keep common byte patterns on Rust's linear-time matcher. PCRE handles
// syntax with different meanings in the two engines, including stacked
// quantifiers, end-of-line assertions, set operations and inline flags.
fn shared_syntax(pattern: &str) -> bool {
    let mut bytes = pattern.bytes().peekable();
    let mut previous = 0;
    let mut in_class = false;
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => match bytes.next() {
                Some(escaped)
                    if escaped.is_ascii_punctuation() || b"AdDwWbBztnrf".contains(&escaped) =>
                {
                    if in_class && b"AbBz".contains(&escaped) {
                        return false;
                    }
                    previous = 0;
                    continue;
                }
                _ => return false,
            },
            b'[' if in_class => return false,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'&' | b'-' | b'~' if in_class && bytes.peek() == Some(&byte) => return false,
            _ if in_class => {}
            b'$' => return false,
            b'(' if bytes.peek() == Some(&b'*') => return false,
            b'(' if bytes.peek() == Some(&b'?') => {
                bytes.next();
                match bytes.next() {
                    Some(b':') => {
                        previous = b'(';
                        continue;
                    }
                    Some(b'<') => {}
                    Some(b'P') if bytes.next() == Some(b'<') => {}
                    _ => return false,
                }
                let mut name_len = 0;
                loop {
                    match bytes.next() {
                        Some(b'>') => break,
                        Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_' => {
                            name_len += 1;
                        }
                        _ => return false,
                    }
                }
                if name_len > 32 {
                    return false;
                }
            }
            b'*' | b'+' if b"*+?})".contains(&previous) => return false,
            b'?' if b"?)".contains(&previous) => return false,
            b'{' => {
                if b"*+?})".contains(&previous) {
                    return false;
                }
                // PCRE limits each repetition count to 65535.
                let mut count = 0u32;
                while let Some(&next) = bytes.peek() {
                    match next {
                        b'0'..=b'9' => count = count * 10 + u32::from(next - b'0'),
                        b',' => count = 0,
                        _ => break,
                    }
                    if count > u16::MAX.into() {
                        return false;
                    }
                    bytes.next();
                }
            }
            _ => {}
        }
        previous = byte;
    }
    true
}

fn path_captures<'a, 'p>(
    path: &str,
    result: &mut Match,
    postfix: Option<Range<usize>>,
    names: impl ExactSizeIterator<Item = Option<&'a str>> + Clone,
    get: impl Fn(usize) -> Option<&'p [u8]>,
) -> Option<()> {
    let has_postfix = postfix.is_some();
    if let Some(value) = postfix {
        // Kong derives the reported prefix from the request and postfix
        // lengths, but forwards the actual captured postfix bytes.
        result.path = Some(path.get(..path.len() - value.len())?.to_owned());
        if value.end != path.len() {
            result.postfix = Some(value);
        }
    }
    if names.len() > 2
        || (names.len() == 2 && !has_postfix && names.clone().nth(1) != Some(Some(POSTFIX)))
    {
        let mut captures = HashMap::new();
        for (index, name) in names.enumerate().filter(|(_, name)| *name != Some(POSTFIX)) {
            if let Some(value) = get(index) {
                let value = String::from_utf8_lossy(value);
                if let Some(name) = name {
                    captures.insert(name.into(), value.to_string());
                }
                captures.insert(index.to_string(), value.into_owned());
            }
        }
        result.captures = Some(captures);
    }
    Some(())
}
