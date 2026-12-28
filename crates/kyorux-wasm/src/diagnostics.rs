use kyorux_pdk::schema::descriptor::fields;
use serde_json::Value;

const MAX_TEXT: usize = 1024;
const MAX_SECRET_FORMS: usize = 64;

pub(crate) fn guest_text(text: &str) -> String {
    let mut output = String::new();
    for ch in text.chars() {
        if ch.is_control() {
            let escaped = ch.escape_debug();
            if output.len() + escaped.len() > MAX_TEXT {
                break;
            }
            output.extend(escaped);
        } else {
            if output.len() + ch.len_utf8() > MAX_TEXT {
                break;
            }
            output.push(ch);
        }
    }
    output
}

#[derive(Default)]
pub(crate) struct Secrets {
    forms: Vec<String>,
    too_many: bool,
}

impl Secrets {
    pub(crate) fn collect(value: &Value, schema: &Value) -> Self {
        let mut secrets = Self::default();
        secrets.visit(value, schema, false);
        // Redact a complete value before any shorter values it contains.
        secrets
            .forms
            .sort_unstable_by_key(|form| std::cmp::Reverse(form.len()));
        secrets
    }

    fn visit(&mut self, value: &Value, schema: &Value, inherited: bool) {
        if self.too_many {
            return;
        }
        let sensitive = inherited || schema["referenceable"] == true || schema["encrypted"] == true;
        match value {
            Value::Object(record) if schema["type"] == "record" => {
                for (field, spec) in fields(schema) {
                    if let Some(value) = record.get(field) {
                        self.visit(value, spec, sensitive);
                    }
                }
            }
            Value::Object(map) => {
                for (key, value) in map {
                    self.visit(&Value::String(key.clone()), &schema["keys"], sensitive);
                    self.visit(value, &schema["values"], sensitive);
                }
            }
            Value::Array(values) => {
                for value in values {
                    self.visit(value, &schema["elements"], sensitive);
                }
            }
            Value::String(secret) if sensitive && !secret.is_empty() => {
                self.add(secret);
                // Serde and guests can quote values using JSON or Rust escapes.
                for quoted in [value.to_string(), format!("{secret:?}")] {
                    self.add(&quoted[1..quoted.len() - 1]);
                }
            }
            Value::Bool(_) | Value::Number(_) if sensitive => self.add(&value.to_string()),
            _ => {}
        }
    }

    fn add(&mut self, form: &str) {
        if self.forms.iter().any(|known| known == form) {
            return;
        }
        if self.forms.len() == MAX_SECRET_FORMS {
            self.too_many = true;
        } else {
            self.forms.push(form.to_owned());
        }
    }

    pub(crate) fn scrub(&self, text: &str) -> Result<String, &'static str> {
        if self.too_many {
            return Err("too many secret forms");
        }
        if !self.forms.is_empty() && text.len() > 4 * MAX_TEXT {
            return Err("message exceeds the redaction size limit");
        }
        let mut text = std::borrow::Cow::Borrowed(text);
        for form in &self.forms {
            if text.contains(form) {
                text = text.replace(form, "[redacted]").into();
                if text.len() > 4 * MAX_TEXT {
                    return Err("replacements exceed the redaction size limit");
                }
            }
        }
        let output = guest_text(&text);
        if self.contains_secret(&text) || self.contains_secret(&output) {
            return Err("message still matches a secret after redaction");
        }
        Ok(output)
    }

    pub(crate) fn message(&self, text: &str) -> String {
        self.scrub(text)
            .unwrap_or_else(|reason| format!("[redacted] ({reason})"))
    }

    pub(crate) fn config_message(&self, text: &str) -> String {
        self.scrub(text).unwrap_or_else(|reason| {
            let redacted = format!("[redacted] ({reason})");
            if self.contains_secret(&redacted) {
                self.generic_config_error()
            } else {
                redacted
            }
        })
    }

    pub(crate) fn generic_config_error(&self) -> String {
        ["plugin rejected its configuration", "invalid configuration"]
            .into_iter()
            .find(|message| !self.contains_secret(message))
            .unwrap_or_default()
            .to_owned()
    }

    fn contains_secret(&self, text: &str) -> bool {
        self.forms.iter().any(|form| text.contains(form))
    }
}
