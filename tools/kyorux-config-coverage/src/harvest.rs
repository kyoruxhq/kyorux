use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use anyhow::{Context, Result, ensure};
use regex::Regex;
use serde_norway::Value;

static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)(?:^\s*|[,{]\s*)["']?_format_version["']?\s*:"#).unwrap());

static LUA_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"--(?:\[(=*)\[)?|\[(=*)\[|"(?:[^"\\]|\\(?s:.))*"|'(?:[^'\\]|\\(?s:.))*'"#).unwrap()
});

static FENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s{0,3}(`{3,}|~{3,})(.*)$").unwrap());

static HEREDOC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^.*<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*$"#).unwrap()
});

#[derive(Debug)]
pub struct Document {
    pub source: String,
    pub contents: String,
    pub file: Option<PathBuf>,
    pub group: &'static str,
}

impl Document {
    pub fn format(&self) -> Option<&'static str> {
        match self.file.as_deref().and_then(Path::extension) {
            Some(ext) if ext.eq_ignore_ascii_case("json") => Some("json"),
            Some(_) => Some("yaml"),
            None => None,
        }
    }

    pub fn yaml(&self) -> Value {
        let mut value = serde_norway::from_str::<Value>(&self.contents).unwrap_or_default();
        let _ = value.apply_merge();
        value
    }
}

#[derive(Default)]
pub struct Harvest {
    pub documents: Vec<Document>,
    pub skipped: Vec<(String, &'static str)>,
}

pub fn collect(root: &Path, extra: Option<&Path>) -> Result<Harvest> {
    ensure!(
        root.join("spec/fixtures").is_dir() && root.join("kyorux").is_dir(),
        "expected the Kyorux source tree at {} (spec/fixtures and kyorux)",
        root.display()
    );
    let mut harvest = Harvest::default();
    walk(root, root, false, &mut harvest)?;
    if let Some(extra) = extra {
        walk(extra, extra, true, &mut harvest)?;
    }
    harvest.documents.sort_by(|a, b| a.source.cmp(&b.source));
    harvest.skipped.sort();
    ensure!(
        !harvest.documents.is_empty(),
        "no declarative configurations found"
    );
    Ok(harvest)
}

fn walk(root: &Path, directory: &Path, extra: bool, harvest: &mut Harvest) -> Result<()> {
    for entry in
        fs::read_dir(directory).with_context(|| format!("reading {}", directory.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if !matches!(
                entry.file_name().to_str(),
                Some(".git" | "node_modules" | "target" | ".venv")
            ) {
                walk(root, &path, extra, harvest)?;
            }
        } else if kind.is_file() {
            let extension = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_ascii_lowercase();
            let relative = path.strip_prefix(root)?;
            let group = if extra {
                "Extra configs"
            } else if relative.starts_with("spec/fixtures") {
                "Spec fixtures"
            } else if relative.starts_with("spec") {
                "Specs"
            } else if relative.starts_with("kyorux") {
                "Kyorux"
            } else {
                "Other reference sources"
            };
            let source = if extra {
                format!("extra/{}", relative.display())
            } else {
                relative.display().to_string()
            };
            let standalone = matches!(extension.as_str(), "yaml" | "yml" | "json");
            if standalone || (!extra && matches!(extension.as_str(), "lua" | "md")) {
                let contents = fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?;
                if standalone {
                    if extra || declarative(&contents) {
                        harvest.documents.push(Document {
                            source,
                            contents,
                            file: Some(path),
                            group,
                        });
                    }
                } else if contents.contains("_format_version") {
                    let mut add = |line, result: Result<String, &'static str>| {
                        let source = format!("{source}:{line}");
                        match result {
                            Ok(contents) => harvest.documents.push(Document {
                                source,
                                contents,
                                file: None,
                                group,
                            }),
                            Err(reason) => harvest.skipped.push((source, reason)),
                        }
                    };
                    if extension == "lua" {
                        lua_documents(&contents, &mut add);
                    } else {
                        markdown_documents(&contents, &mut add);
                    }
                }
            }
        }
    }
    Ok(())
}

fn declarative(contents: &str) -> bool {
    let contents = contents.trim_start_matches('\u{feff}').trim_start();
    if !VERSION.is_match(contents) {
        return false;
    }
    // A parse error still matters for a candidate. For valid syntax, require
    // the marker at the document root to exclude wrapped examples and prose.
    serde_norway::from_str::<Value>(contents)
        .map_or(true, |value| value.get("_format_version").is_some())
}

fn lua_documents(input: &str, add: &mut impl FnMut(usize, Result<String, &'static str>)) {
    let mut offset = 0;
    while let Some(token) = LUA_TOKEN.captures_at(input, offset) {
        let matched = token.get(0).unwrap();
        let comment = matched.as_str().starts_with("--");
        let body_start = matched.end();
        let (body, start, end) = if let Some(level) = token.get(1).or_else(|| token.get(2)) {
            let closing = format!("]{}]", level.as_str());
            let Some(length) = input[body_start..].find(&closing) else {
                break;
            };
            let body = &input[body_start..body_start + length];
            (body, body_start, body_start + length + closing.len())
        } else if comment {
            offset = input[body_start..]
                .find('\n')
                .map_or(input.len(), |len| body_start + len + 1);
            continue;
        } else {
            (
                &matched.as_str()[1..matched.len() - 1],
                matched.start() + 1,
                matched.end(),
            )
        };
        offset = end;
        if comment || !body.contains("_format_version") {
            continue;
        }
        let line = line_at(input, start + body.find("_format_version").unwrap());
        let next = input[end..].trim_start();
        let previous = input[..matched.start()].trim_end();
        if (next.starts_with("..") || previous.ends_with("..")) && VERSION.is_match(body) {
            add(line, Err("Lua string concatenation"));
            continue;
        }
        let decoded = if token.get(2).is_some() {
            Some(body.to_owned())
        } else {
            decode_lua_string(body)
        };
        let Some(decoded) = decoded else {
            add(line, Err("unreadable Lua string literal"));
            continue;
        };
        if !declarative(&decoded) {
            continue;
        }
        let placeholder = ["%s", "%d", "%q", "%i", "%f"]
            .iter()
            .any(|pct| decoded.contains(pct));
        if (placeholder && (next.starts_with(',') || next.starts_with("):format(")))
            || (next.starts_with(',') && previous.ends_with('{') && !decoded.trim().contains('\n'))
        {
            add(line, Err("Lua format arguments or runtime assembly"));
        } else {
            add(line, Ok(decoded));
        }
    }
}

fn decode_lua_string(body: &str) -> Option<String> {
    let mut bytes = body.bytes().peekable();
    let mut output = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            output.push(byte);
            continue;
        }
        let escaped = match bytes.next()? {
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' | b'\n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            b'\r' => {
                bytes.next_if_eq(&b'\n');
                b'\n'
            }
            b'x' => {
                let high = (bytes.next()? as char).to_digit(16)?;
                let low = (bytes.next()? as char).to_digit(16)?;
                (high * 16 + low) as u8
            }
            b'z' => {
                while bytes.next_if(u8::is_ascii_whitespace).is_some() {}
                continue;
            }
            digit @ b'0'..=b'9' => {
                let mut value = u16::from(digit - b'0');
                for _ in 0..2 {
                    let Some(digit) = bytes.next_if(u8::is_ascii_digit) else {
                        break;
                    };
                    value = value * 10 + u16::from(digit - b'0');
                }
                u8::try_from(value).ok()?
            }
            other => other,
        };
        output.push(escaped);
    }
    String::from_utf8(output).ok()
}

fn markdown_documents(input: &str, add: &mut impl FnMut(usize, Result<String, &'static str>)) {
    let mut open = None;
    let mut offset = 0;
    for line in input.split_inclusive('\n') {
        if let Some(fence) = FENCE.captures(line.trim_end()) {
            let delimiter = fence.get(1).unwrap().as_str();
            let info = fence.get(2).unwrap().as_str().trim();
            if let Some((start, length, marker)) = open {
                if info.is_empty() && delimiter.len() >= length && delimiter.starts_with(marker) {
                    let body = &input[start..offset];
                    let mut check = |body: &str, start| {
                        if declarative(body) {
                            let line =
                                line_at(input, start + body.find("_format_version").unwrap());
                            add(line, Ok(body.to_owned()));
                        }
                    };
                    if HEREDOC.is_match(body) {
                        for capture in HEREDOC.captures_iter(body) {
                            let start_in_body = capture.get(0).unwrap().end();
                            let rest = &body[start_in_body..];
                            if let Some(end) = rest
                                .split_inclusive('\n')
                                .scan(0, |offset, line| {
                                    let start = *offset;
                                    *offset += line.len();
                                    Some((start, line))
                                })
                                .find_map(|(offset, line)| {
                                    (line.trim() == &capture[1]).then_some(offset)
                                })
                            {
                                check(&rest[..end], start + start_in_body);
                            }
                        }
                    } else {
                        check(body, start);
                    }
                    open = None;
                }
            } else {
                open = Some((
                    offset + line.len(),
                    delimiter.len(),
                    delimiter.as_bytes()[0] as char,
                ));
            }
        }
        offset += line.len();
    }
}

fn line_at(input: &str, byte: usize) -> usize {
    input.as_bytes()[..byte]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_lua_literals_and_marks_templates() {
        let source = r#"
          --[==[ [[_format_version: "0"]] ]==]
          local json = [=[{"_format_version":"3.0","plugins":[]}]=]
          local yaml = '_format_version: "3.0"\nservices: []'
          local template = fmt([[
            _format_version: "3.0"
            services: [{host: "%s"}]
          ]], host)
          local fragment = "_format_version: " .. version
          local unrelated = [[ {"record":{"_format_version":"3.0"}} ]]
        "#;
        let mut found = Vec::new();
        lua_documents(source, &mut |line, result| found.push((line, result)));
        assert_eq!(found.len(), 4);
        assert_eq!(
            found[0],
            (3, Ok(r#"{"_format_version":"3.0","plugins":[]}"#.into()))
        );
        assert_eq!(
            found[1],
            (4, Ok("_format_version: \"3.0\"\nservices: []".into()))
        );
        assert!(found[2].1.is_err());
        assert!(found[3].1.is_err());
    }

    #[test]
    fn extracts_fenced_documents_and_heredocs() {
        let source = "prose\n```yaml\n_format_version: 3.0\n```\n\n```bash\ncat <<'EOF'\n_format_version: 3.0\nEOF\n```\n";
        let mut lines = Vec::new();
        markdown_documents(source, &mut |line, _| lines.push(line));
        assert_eq!(lines, vec![3, 8]);
    }
}
