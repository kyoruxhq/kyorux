use std::io;
use std::path::Path;

use bytes::Bytes;

pub const PROPERTIES: [&str; 4] = [
    "error_template_html",
    "error_template_json",
    "error_template_xml",
    "error_template_plain",
];

#[derive(Default)]
pub struct ErrorTemplates([Option<Template>; 4]);

impl ErrorTemplates {
    /// Resolve file paths relative to the process working directory, then
    /// compile the immutable templates before opening any listeners.
    pub fn load(values: [&str; 4], mut warn: impl FnMut(String)) -> Self {
        let mut templates = Self::default();
        for ((slot, value), property) in templates.0.iter_mut().zip(values).zip(PROPERTIES) {
            if matches!(value, "" | "NONE") {
                continue;
            }
            match source(value)
                .map_err(|error| error.to_string())
                .and_then(|raw| Template::compile(&raw).map_err(String::from))
            {
                Ok(template) => *slot = Some(template),
                Err(reason) => warn(format!(
                    "Warning: {property}: {reason}, using the built-in page"
                )),
            }
        }
        templates
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    pub(crate) fn render(&self, content_type: &str, message: &str, id: &str) -> Option<Bytes> {
        let media = super::error_media_type(content_type);
        let index = match media {
            "text/html" => 0,
            "application/json" => 1,
            "application/xml" => 2,
            "text/plain" => 3,
            _ => return None,
        };
        Some(self.0[index].as_ref()?.render(media, [message, id]))
    }
}

fn source(value: &str) -> io::Result<Vec<u8>> {
    let path = Path::new(value);
    if !path.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    std::fs::read(path)
}

struct Template(Vec<Part>);

enum Part {
    Literal(Vec<u8>),
    Quoted(usize),
    String {
        argument: usize,
        left: bool,
        width: usize,
        precision: Option<usize>,
    },
}

impl Template {
    fn compile(mut raw: &[u8]) -> Result<Self, &'static str> {
        let mut parts = Vec::new();
        let mut literal = Vec::new();
        let mut argument = 0;
        while let Some(percent) = raw.iter().position(|&b| b == b'%') {
            literal.extend_from_slice(&raw[..percent]);
            raw = &raw[percent + 1..];
            if let Some(remaining) = raw.strip_prefix(b"%") {
                literal.push(b'%');
                raw = remaining;
                continue;
            }
            if !literal.is_empty() {
                parts.push(Part::Literal(std::mem::take(&mut literal)));
            }
            if argument == 2 {
                return Err("format takes at most two arguments (message and request ID)");
            }
            let flags = raw.iter().take_while(|b| b"-+ #0".contains(b)).count();
            let left = raw[..flags].contains(&b'-');
            raw = &raw[flags..];
            let width = decimal(&mut raw)?;
            let precision = if let Some(rest) = raw.strip_prefix(b".") {
                raw = rest;
                Some(decimal(&mut raw)?)
            } else {
                None
            };
            let (conversion, rest) = raw.split_first().ok_or("unfinished format specifier")?;
            raw = rest;
            parts.push(match conversion {
                b's' => Part::String {
                    argument,
                    left,
                    width,
                    precision,
                },
                b'q' => Part::Quoted(argument),
                _ => return Err("invalid format specifier (expected %s, %q or %%)"),
            });
            argument += 1;
        }
        literal.extend_from_slice(raw);
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self(parts))
    }

    fn render(&self, media: &str, arguments: [&str; 2]) -> Bytes {
        let mut result = Vec::new();
        for part in &self.0 {
            match part {
                Part::Literal(bytes) => result.extend_from_slice(bytes),
                Part::Quoted(argument) => quote(&mut result, arguments[*argument].as_bytes()),
                Part::String {
                    argument,
                    left,
                    width,
                    precision,
                } => {
                    let value = arguments[*argument];
                    let limit = precision.unwrap_or(value.len()).min(value.len());
                    // Apply precision before escaping so it cannot split an escape sequence.
                    let escaped;
                    let bytes = if *argument == 0 && media != "text/plain" {
                        escaped = super::escape(media, &value[..value.floor_char_boundary(limit)]);
                        escaped.as_bytes()
                    } else {
                        &value.as_bytes()[..limit]
                    };
                    let padding = width.saturating_sub(limit);
                    if !left {
                        result.resize(result.len() + padding, b' ');
                    }
                    result.extend_from_slice(bytes);
                    if *left {
                        result.resize(result.len() + padding, b' ');
                    }
                }
            }
        }
        Bytes::from(result)
    }
}

fn decimal(raw: &mut &[u8]) -> Result<usize, &'static str> {
    let count = raw.iter().take_while(|b| b.is_ascii_digit()).count();
    if count > 2 {
        return Err("format width and precision must be at most 99");
    }
    let (digits, rest) = raw.split_at(count);
    *raw = rest;
    Ok(digits
        .iter()
        .fold(0, |number, digit| number * 10 + usize::from(digit - b'0')))
}

fn quote(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            b'"' | b'\\' | b'\n' => out.extend_from_slice(&[b'\\', byte]),
            0..=31 | 127 => {
                let digits = if bytes.get(index + 1).is_some_and(u8::is_ascii_digit) {
                    format!("{byte:03}")
                } else {
                    byte.to_string()
                };
                out.push(b'\\');
                out.extend_from_slice(digits.as_bytes());
            }
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_string_arguments_but_preserves_lua_quoting() {
        let template = Template::compile(b"%s/%q/%%").unwrap();
        assert_eq!(
            template.render("text/html", ["<&", "a\"b"]),
            &b"&lt;&amp;/\"a\\\"b\"/%"[..]
        );
        let quoted = Template::compile(b"%q").unwrap();
        assert_eq!(
            quoted.render("application/json", ["<\"\\", ""]),
            &b"\"<\\\"\\\\\""[..]
        );
        let limited = Template::compile(b"\"%.1s\"").unwrap();
        assert_eq!(
            limited.render("application/json", ["\\x", ""]),
            &b"\"\\\\\""[..]
        );
        assert!(Template::compile(b"%s %s %s").is_err());
        assert!(Template::compile(b"%").is_err());
    }
}
