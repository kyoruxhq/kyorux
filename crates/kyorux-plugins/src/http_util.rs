use regex_syntax::ast::Ast;
use std::collections::HashMap;
use time::{Date, Month, Time};

// ngx.parse_http_time accepts RFC 822, RFC 850 and asctime dates. It skips
// the weekday and interprets the date and clock as UTC.
pub(crate) fn parse_http_time(value: &str) -> Option<u64> {
    let weekday_end = value.find([' ', ','])?;
    let mut fields = value[weekday_end + 1..].split_ascii_whitespace();
    let first = fields.next()?;
    let (year, month, day, clock) = if value.as_bytes()[weekday_end] == b' ' {
        let day = fields.next()?;
        let clock = fields.next()?;
        (digits(fields.next()?, 4)?, first, day, clock)
    } else if let Some((day, rest)) = first.split_once('-') {
        let (month, year) = rest.split_once('-')?;
        let year = digits(year, 2)?;
        let century = if year < 70 { 2000 } else { 1900 };
        (century + year, month, day, fields.next()?)
    } else {
        let month = fields.next()?;
        let year = digits(fields.next()?, 4)?;
        (year, month, first, fields.next()?)
    };
    let month_index = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|&name| name == month)?;
    let month = Month::try_from(month_index as u8 + 1).ok()?;
    let date = Date::from_calendar_date(i32::from(year), month, day.parse().ok()?).ok()?;
    let (hour, clock) = clock.get(..8)?.split_once(':')?;
    let (minute, second) = clock.split_once(':')?;
    let clock = Time::from_hms(
        digits(hour, 2)? as u8,
        digits(minute, 2)? as u8,
        digits(second, 2)? as u8,
    )
    .ok()?;
    date.with_time(clock)
        .assume_utc()
        .unix_timestamp()
        .try_into()
        .ok()
}

fn digits(value: &str, width: usize) -> Option<u16> {
    (value.len() == width && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

#[derive(Default)]
pub(crate) struct MediaType<'a> {
    pub kind: &'a [u8],
    pub subtype: &'a [u8],
    pub params: HashMap<Vec<u8>, &'a [u8]>,
}

impl<'a> MediaType<'a> {
    pub fn parse(input: &'a [u8]) -> Option<Self> {
        let (kind, rest) = token(input)?;
        let (subtype, mut rest) = if let Some(tail) = rest.strip_prefix(b"/") {
            token(tail)?
        } else if kind == b"*" {
            (kind, rest)
        } else {
            return None;
        };

        let mut params = HashMap::new();
        while !rest.is_empty() {
            let tail = spacing(rest).strip_prefix(b";")?;
            let (name, tail) = token(spacing(tail))?;
            let tail = tail.strip_prefix(b"=")?;
            let (value, tail) = if let Some(quoted) = tail.strip_prefix(b"\"") {
                let end = quoted.iter().position(|&byte| byte == b'"')?;
                let (value, tail) = (&quoted[..end], &quoted[end + 1..]);
                if value.iter().any(u8::is_ascii_control) {
                    return None;
                }
                (value, tail)
            } else {
                token(tail)?
            };
            params.insert(name.to_ascii_lowercase(), value);
            rest = tail;
        }
        Some(Self {
            kind,
            subtype,
            params,
        })
    }
}

fn spacing(input: &[u8]) -> &[u8] {
    let start = input
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(input.len());
    &input[start..]
}

fn token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = input
        .iter()
        .position(|b| !b.is_ascii_graphic() || b"()<>@,;:\\\"/[]?={}".contains(b))
        .unwrap_or(input.len());
    (end > 0).then(|| input.split_at(end))
}

// Rust accepts stacked quantifiers as nested repetitions. PCRE rejects
// invalid stacks like ** and gives possessive quantifiers different semantics.
pub(crate) fn has_unsupported_repetition(ast: &Ast) -> bool {
    match ast {
        Ast::Repetition(repeat) => {
            matches!(*repeat.ast, Ast::Repetition(_) | Ast::Assertion(_))
                || has_unsupported_repetition(&repeat.ast)
        }
        Ast::Group(group) => has_unsupported_repetition(&group.ast),
        Ast::Alternation(alt) => alt.asts.iter().any(has_unsupported_repetition),
        Ast::Concat(concat) => concat.asts.iter().any(has_unsupported_repetition),
        _ => false,
    }
}
